# sources/geo.py
import ipaddress
import requests
import geoip2.database
import geoip2.errors
import pycountry
from typing import Generator, Iterable, Optional

DB_PATH = "data/GeoLite2-City.mmdb"
RIPE_BASE = "https://stat.ripe.net/data"
APP_ID = "ipdump"

# Raised when the GeoLite2 db or RIPE country list isn't available
class GeoError(Exception):
    pass

# Load the reader once at module level - opening it per-IP would be very slow
_reader = None

def _get_reader() -> geoip2.database.Reader:
    global _reader
    if _reader is None:
        try:
            _reader = geoip2.database.Reader(DB_PATH)
        except FileNotFoundError:
            raise GeoError(
                f"GeoLite2 database not found at '{DB_PATH}'. "
                "Download it from maxmind.com and place it in the data/ directory."
            )
    return _reader

# All location labels for an IP (city, regions, country name + ISO), lowercased
def _location_labels(ip: str) -> set[str]:
    reader = _get_reader()
    try:
        record = reader.city(ip)
    except geoip2.errors.AddressNotFoundError:
        return set()

    labels: set[str] = set()
    if record.city.name:
        labels.add(record.city.name.lower())
    for sub in record.subdivisions:
        if sub.name:
            labels.add(sub.name.lower())
        if sub.iso_code:
            labels.add(sub.iso_code.lower())
    if record.country.name:
        labels.add(record.country.name.lower())
    if record.country.iso_code:
        labels.add(record.country.iso_code.lower())
    return labels

# Keep only IPs whose location matches every term (city/region/country)
def filter_by_geo(ips: Iterable[str], terms) -> Generator[str, None, None]:
    if isinstance(terms, str):
        terms = [terms]
    terms = [t.strip().lower() for t in terms if t and t.strip()]
    if not terms:
        yield from ips
        return

    for ip in ips:
        labels = _location_labels(ip)
        if all(term in labels for term in terms):
            yield ip

# Common non-ISO aliases people actually type
_COUNTRY_ALIASES = {"uk": "GB", "uae": "AE"}

# Resolve a country name or ISO code to (alpha_2, name), or (None, None).
# Strict on purpose: a region like "British Columbia" must not match a country.
def resolve_country(token: str) -> tuple[Optional[str], Optional[str]]:
    token = (token or "").strip()
    if not token:
        return None, None

    alias = _COUNTRY_ALIASES.get(token.lower())
    if alias:
        token = alias

    # ISO alpha-2 ("US") or alpha-3 ("USA")
    if len(token) in (2, 3):
        country = (pycountry.countries.get(alpha_2=token.upper())
                   or pycountry.countries.get(alpha_3=token.upper()))
        if country:
            return country.alpha_2, country.name

    # Exact name match, case-insensitive (name / official / common)
    low = token.lower()
    for country in pycountry.countries:
        names = {country.name.lower()}
        for attr in ("official_name", "common_name"):
            value = getattr(country, attr, None)
            if value:
                names.add(value.lower())
        if low in names:
            return country.alpha_2, country.name

    return None, None

# RIPE returns CIDRs and occasionally a.b.c.d-e.f.g.h ranges; convert ranges to CIDRs
def _normalize_prefixes(entries: Iterable[str]) -> list[str]:
    out: list[str] = []
    for entry in entries:
        entry = entry.strip()
        if "-" in entry:
            start, _, end = entry.partition("-")
            try:
                for net in ipaddress.summarize_address_range(
                    ipaddress.IPv4Address(start.strip()),
                    ipaddress.IPv4Address(end.strip()),
                ):
                    out.append(str(net))
            except ValueError:
                continue
        elif entry:
            out.append(entry)
    return out

# All IPv4 prefixes registered to a country (ISO alpha-2 code)
def get_cidrs_for_country(country_code: str) -> list[str]:
    url = f"{RIPE_BASE}/country-resource-list/data.json"
    params = {"sourceapp": APP_ID, "resource": country_code}
    try:
        response = requests.get(url, params=params, timeout=20)
        response.raise_for_status()
    except requests.RequestException as e:
        raise GeoError(f"Failed to fetch country IP ranges for '{country_code}': {e}")

    data = response.json()
    ipv4 = data.get("data", {}).get("resources", {}).get("ipv4", [])
    return _normalize_prefixes(ipv4)

# A parsed --geo value like "Chicago, Illinois, US". If the last part is a
# country it becomes country_code/country_name and sub_terms holds the rest.
class GeoQuery:
    def __init__(self, raw: str):
        self.raw = raw
        self.parts = [p.strip() for p in raw.split(",") if p.strip()]
        self.country_code = None
        self.country_name = None
        self.sub_terms = list(self.parts)

        if self.parts:
            code, name = resolve_country(self.parts[-1])
            if code:
                self.country_code = code
                self.country_name = name
                self.sub_terms = self.parts[:-1]

    @property
    def all_terms(self) -> list[str]:
        return self.parts
