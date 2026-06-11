# sources/geo.py
import ipaddress
import requests
import geoip2.database
import geoip2.errors
import maxminddb
import pycountry
from typing import Generator, Iterable, NamedTuple

DB_PATH = "data/GeoLite2-City.mmdb"
RIPE_BASE = "https://stat.ripe.net/data"
APP_ID = "ipdump"

# Raised when the GeoLite2 db, RIPE country list, or a geo code is bad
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

# Raw maxminddb reader, used to iterate networks (the geoip2 reader can't)
_db = None

def _get_db() -> maxminddb.Reader:
    global _db
    if _db is None:
        try:
            _db = maxminddb.open_database(DB_PATH)
        except FileNotFoundError:
            raise GeoError(
                f"GeoLite2 database not found at '{DB_PATH}'. "
                "Download it from maxmind.com and place it in the data/ directory."
            )
    return _db

# A country or region identified by an ISO code
class Location(NamedTuple):
    code: str   # "US" or "US-IL"
    name: str   # "United States" or "Illinois, United States"
    kind: str   # "country" or "region"

def _country_name(alpha2: str) -> str:
    country = pycountry.countries.get(alpha_2=alpha2)
    return country.name if country else alpha2

# Search ISO countries and regions by name or code, e.g. "illinois" -> US-IL
def search_locations(query: str) -> list[Location]:
    q = query.strip().lower()
    if not q:
        return []

    countries = []
    matched_countries = set()
    for c in pycountry.countries:
        names = [c.name, getattr(c, "official_name", ""), getattr(c, "common_name", "")]
        if q in (c.alpha_2.lower(), c.alpha_3.lower()) or any(q in (n or "").lower() for n in names):
            countries.append(Location(c.alpha_2, c.name, "country"))
            matched_countries.add(c.alpha_2)

    # A region matches on its own name/code, or because its country matched
    regions = []
    for s in pycountry.subdivisions:
        if s.country_code in matched_countries or q in s.code.lower() or q in s.name.lower():
            regions.append(Location(s.code, f"{s.name}, {_country_name(s.country_code)}", "region"))

    countries.sort(key=lambda l: l.code)
    regions.sort(key=lambda l: l.code)
    return countries + regions

# A parsed --geo code: a country, optionally narrowed to one region
class GeoTarget:
    def __init__(self, code: str):
        self.raw = code
        text = code.strip().upper()
        if "-" in text:
            sub = pycountry.subdivisions.get(code=text)
            if not sub:
                raise GeoError(f"Unknown region code '{code}'. Use --list-geo to search.")
            self.country_code = sub.country_code
            self.subdivision = text.split("-", 1)[1]
            self.code = text
            self.name = f"{sub.name}, {_country_name(sub.country_code)}"
        else:
            country = (pycountry.countries.get(alpha_2=text)
                       or pycountry.countries.get(alpha_3=text))
            if not country:
                raise GeoError(f"Unknown country code '{code}'. Use --list-geo to search.")
            self.country_code = country.alpha_2
            self.subdivision = None
            self.code = country.alpha_2
            self.name = country.name

# Keep only IPs matching the target country (and region, if set)
def filter_by_location(ips: Iterable[str], target: GeoTarget) -> Generator[str, None, None]:
    reader = _get_reader()
    for ip in ips:
        try:
            record = reader.city(ip)
        except geoip2.errors.AddressNotFoundError:
            continue
        if record.country.iso_code != target.country_code:
            continue
        if target.subdivision and not any(
            (s.iso_code or "").upper() == target.subdivision for s in record.subdivisions
        ):
            continue
        yield ip

# Scan the local GeoLite2 db and yield IPv4 networks matching the target.
# This is how we resolve a region to CIDRs without expanding a whole country.
def networks_for_target(target: GeoTarget) -> Generator[str, None, None]:
    cc, sub = target.country_code, target.subdivision
    for network, record in _get_db():
        if network.version != 4:
            continue
        if (record.get("country") or {}).get("iso_code") != cc:
            continue
        if sub and not any(
            (s.get("iso_code") or "").upper() == sub
            for s in (record.get("subdivisions") or [])
        ):
            continue
        yield str(network)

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
        data = response.json()
    except (requests.RequestException, ValueError) as e:
        raise GeoError(f"Failed to fetch country IP ranges for '{country_code}': {e}")

    ipv4 = data.get("data", {}).get("resources", {}).get("ipv4", [])
    return _normalize_prefixes(ipv4)
