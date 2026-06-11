# sources/geo.py
import geoip2.database
import geoip2.errors
from typing import Generator

DB_PATH = "data/GeoLite2-City.mmdb"

# Load the reader once at module level - opening it per-IP would be very slow
_reader = None

def _get_reader() -> geoip2.database.Reader:
    global _reader
    if _reader is None:
        try:
            _reader = geoip2.database.Reader(DB_PATH)
        except FileNotFoundError:
            raise FileNotFoundError(
                f"GeoLite2 database not found at '{DB_PATH}'. "
                "Download it from maxmind.com and place it in the data/ directory."
            )
    return _reader

# Return the city, subdivision, and country for an IP as a tuple
def _get_location(ip: str) -> tuple[str, str, str]:
    reader = _get_reader()
    try:
        record = reader.city(ip)
        city = record.city.name or ""
        region = record.subdivisions.most_specific.name or ""
        country = record.country.name or ""
        return city, region, country
    except geoip2.errors.AddressNotFoundError:
        return "", "", ""

# Filter an iterable of IP strings to only those matching a location query
def filter_by_geo(ips: Generator[str, None, None], location: str) -> Generator[str, None, None]:
    location_lower = location.lower()
    for ip in ips:
        city, region, country = _get_location(ip)
        if location_lower in (city.lower(), region.lower(), country.lower()):
            yield ip