# sources/asn.py
import sys
import requests
from typing import Generator, NamedTuple

RIPE_BASE = "https://stat.ripe.net/data"
APP_ID = "ipdump"  # identifies us to RIPE's API

# Raised when RIPE Stat calls fail or return no useful data
class ASNLookupError(Exception):
    pass

# One ASN match, e.g. AS13335 / "CLOUDFLARENET - Cloudflare, Inc."
class ASN(NamedTuple):
    value: str
    description: str

# GET a RIPE Stat data call, raising ASNLookupError on any request failure
def _ripe_get(url: str, resource: str) -> dict:
    params = {"sourceapp": APP_ID, "resource": resource}
    try:
        response = requests.get(url, params=params, timeout=10)
        response.raise_for_status()  # raises on 4xx/5xx
        return response.json()
    except (requests.RequestException, ValueError) as e:
        raise ASNLookupError(f"RIPE request failed for '{resource}': {e}")

# Search RIPE Stat for an org name, returning matching ASNs with descriptions
def search_asns(org_name: str) -> list[ASN]:
    url = f"{RIPE_BASE}/searchcomplete/data.json"
    data = _ripe_get(url, org_name)
    categories = data.get("data", {}).get("categories", [])

    asns = []
    for category in categories:
        if category.get("category") == "ASNs":
            for suggestion in category.get("suggestions", []):
                asns.append(ASN(
                    value=suggestion["value"],
                    description=suggestion.get("description", ""),
                ))

    if not asns:
        raise ASNLookupError(f"No ASNs found for org: '{org_name}'")

    return asns

# All announced IPv4 prefixes for an ASN string like "AS13335"
def _get_prefixes_for_asn(asn: str) -> list[str]:
    url = f"{RIPE_BASE}/announced-prefixes/data.json"
    data = _ripe_get(url, asn)
    prefixes_raw = data.get("data", {}).get("prefixes", [])

    # Filter IPv4 only - IPv6 prefixes contain ":"
    prefixes = [
        entry["prefix"]
        for entry in prefixes_raw
        if ":" not in entry["prefix"]
    ]

    return prefixes

# Yield IPv4 CIDRs for an explicit list of ASNs (progress on stderr)
def get_cidrs_for_asns(asns: list[str]) -> Generator[str, None, None]:
    for asn in asns:
        print(f"[asn] Fetching prefixes for {asn}...", file=sys.stderr)
        prefixes = _get_prefixes_for_asn(asn)
        print(f"[asn]   -> {len(prefixes)} IPv4 prefixes", file=sys.stderr)
        yield from prefixes

# Yield IPv4 CIDRs across every ASN matching an org name
def get_cidrs_for_org(org_name: str) -> Generator[str, None, None]:
    print(f"[asn] Looking up ASNs for '{org_name}'...", file=sys.stderr)
    asns = search_asns(org_name)
    print(f"[asn] Found {len(asns)} ASN(s): {', '.join(a.value for a in asns)}", file=sys.stderr)
    yield from get_cidrs_for_asns([a.value for a in asns])
