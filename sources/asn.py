# sources/asn.py
import sys
import requests
from typing import Generator, NamedTuple

RIPE_BASE = "https://stat.ripe.net/data"
APP_ID = "ipdump"  # identifies us to RIPE's API

class ASNLookupError(Exception):
    """Raised when RIPE Stat API calls fail or return no useful data."""
    pass


class ASN(NamedTuple):
    """A single ASN match from a search, e.g. AS13335 / 'CLOUDFLARENET - Cloudflare, Inc.'"""
    value: str        # e.g. "AS13335"
    description: str   # e.g. "CLOUDFLARENET - Cloudflare, Inc."


def search_asns(org_name: str) -> list[ASN]:
    """
    Search RIPE Stat for an org name and return all matching ASNs, each with
    its human-readable description so the caller can decide which to enumerate.
    """
    url = f"{RIPE_BASE}/searchcomplete/data.json"
    params = {"sourceapp": APP_ID, "resource": org_name}

    response = requests.get(url, params=params, timeout=10)
    response.raise_for_status()  # raises on 4xx/5xx

    data = response.json()
    categories = data.get("data", {}).get("categories", [])

    asns = []
    for category in categories:
        if category.get("category") == "ASNs":
            for suggestion in category.get("suggestions", []):
                asns.append(ASN(
                    value=suggestion["value"],                  # e.g. "AS13335"
                    description=suggestion.get("description", ""),
                ))

    if not asns:
        raise ASNLookupError(f"No ASNs found for org: '{org_name}'")

    return asns


def _get_prefixes_for_asn(asn: str) -> list[str]:
    """
    Given an ASN string (e.g. "AS13335"), return all announced IPv4 prefixes.
    """
    url = f"{RIPE_BASE}/announced-prefixes/data.json"
    params = {"sourceapp": APP_ID, "resource": asn}

    response = requests.get(url, params=params, timeout=10)
    response.raise_for_status()

    data = response.json()
    prefixes_raw = data.get("data", {}).get("prefixes", [])

    # Filter IPv4 only — IPv6 prefixes contain ":"
    prefixes = [
        entry["prefix"]
        for entry in prefixes_raw
        if ":" not in entry["prefix"]
    ]

    return prefixes


def get_cidrs_for_asns(asns: list[str]) -> Generator[str, None, None]:
    """
    Yield all announced IPv4 CIDR blocks for an explicit list of ASNs.
    Progress is logged to stderr so stdout stays clean for piping.
    """
    for asn in asns:
        print(f"[asn] Fetching prefixes for {asn}...", file=sys.stderr)
        prefixes = _get_prefixes_for_asn(asn)
        print(f"[asn]   -> {len(prefixes)} IPv4 prefixes", file=sys.stderr)
        yield from prefixes


def get_cidrs_for_org(org_name: str) -> Generator[str, None, None]:
    """
    Convenience interface: given an org name, yield all announced IPv4 CIDR
    blocks across *every* matching ASN. Use search_asns() + get_cidrs_for_asns()
    if you want to enumerate only a subset.
    """
    print(f"[asn] Looking up ASNs for '{org_name}'...", file=sys.stderr)
    asns = search_asns(org_name)
    print(f"[asn] Found {len(asns)} ASN(s): {', '.join(a.value for a in asns)}", file=sys.stderr)
    yield from get_cidrs_for_asns([a.value for a in asns])
