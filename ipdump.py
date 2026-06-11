# ipdump.py
import argparse
import sys
from sources.cidr import expand_cidrs, estimate_count
from sources.asn import search_asns, get_cidrs_for_asns, ASNLookupError
from sources.geo import (search_locations, filter_by_location, get_cidrs_for_country,
                         networks_for_target, GeoTarget, GeoError)
from output import (write_ips, preflight_check, print_asn_table, prompt_asn_selection,
                    print_location_table, collect_with_spinner)

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ipdump",
        description="Dump lists of IP addresses to a file or stdout."
    )
    # Require at least one source
    sources = parser.add_argument_group("sources")
    sources.add_argument("--cidr", metavar="CIDR", action="append",
        help="CIDR block to expand, e.g. 10.0.0.0/24. Can be specified multiple times.")
    sources.add_argument("--org", metavar="ORG",
        help="Organization name to look up via RIPE BGP data, e.g. 'Cloudflare'. "
             "On an interactive terminal you'll be prompted to pick which ASNs to "
             "enumerate; otherwise all matching ASNs are used.")
    sources.add_argument("--asn", metavar="ASN", action="append",
        help="Specific ASN to enumerate, e.g. AS13335. Can be specified multiple times.")

    # Discovery
    discovery = parser.add_argument_group("discovery")
    discovery.add_argument("--list-asns", metavar="ORG",
        help="Search for ASNs by organization name, print the matches, and exit. "
             "Use this to find ASNs to pass to --asn.")
    discovery.add_argument("--list-geo", metavar="QUERY",
        help="Search for country/region codes by name, print the matches, and exit. "
             "Use this to find codes to pass to --geo.")

    # Location (source and/or filter)
    filters = parser.add_argument_group("location")
    filters.add_argument("--geo", metavar="CODE",
        help="ISO country or region code, e.g. 'US', 'CA', 'US-IL', 'CA-BC'. With no "
             "other source the country is enumerated and a region code filters it. "
             "Combined with --asn/--org/--cidr, it just filters those IPs. "
             "Use --list-geo to find codes.")

    # Output
    output = parser.add_argument_group("output")
    output.add_argument("--output", metavar="FILE",
        help="Write IPs to this file. If omitted, IPs are written to stdout.")

    return parser

def main():
    parser = build_parser()
    args = parser.parse_args()

    # Discovery mode: search ASNs by org name, print them, and exit.
    if args.list_asns:
        try:
            asns = search_asns(args.list_asns)
        except ASNLookupError as e:
            print(f"[error] {e}", file=sys.stderr)
            sys.exit(1)
        print_asn_table(args.list_asns, asns)
        sys.exit(0)

    # Discovery mode: search location codes, print them, and exit.
    if args.list_geo:
        locations = search_locations(args.list_geo)
        if not locations:
            print(f"[error] No locations found for '{args.list_geo}'", file=sys.stderr)
            sys.exit(1)
        print_location_table(args.list_geo, locations)
        sys.exit(0)

    # Must provide at least one source (--geo can also act as a source)
    if not args.cidr and not args.org and not args.asn and not args.geo:
        parser.print_help()
        sys.exit(1)

    has_explicit_source = bool(args.cidr or args.org or args.asn)
    try:
        geo = GeoTarget(args.geo) if args.geo else None
    except GeoError as e:
        print(f"[error] {e}", file=sys.stderr)
        sys.exit(1)

    cidrs = []

    # Collect ASNs to enumerate, order-preserving and de-duplicated
    asn_values: list[str] = []

    def _add_asn(value: str) -> None:
        if value not in asn_values:
            asn_values.append(value)

    # Explicit --asn flags
    if args.asn:
        for value in args.asn:
            _add_asn(value)

    # --org: pick interactively on a TTY, else enumerate all matches
    if args.org:
        try:
            matches = search_asns(args.org)
        except ASNLookupError as e:
            print(f"[error] {e}", file=sys.stderr)
            sys.exit(1)

        if sys.stdin.isatty() and sys.stderr.isatty():
            selected = prompt_asn_selection(args.org, matches)
            if not selected:
                print("[!] No ASNs selected. Aborted.", file=sys.stderr)
                sys.exit(0)
            for value in selected:
                _add_asn(value)
        else:
            print(f"[asn] Found {len(matches)} ASN(s) for '{args.org}': "
                  f"{', '.join(a.value for a in matches)}", file=sys.stderr)
            for asn in matches:
                _add_asn(asn.value)

    # Resolve chosen ASNs to CIDR prefixes via RIPE BGP data
    if asn_values:
        try:
            cidrs.extend(get_cidrs_for_asns(asn_values))
        except ASNLookupError as e:
            print(f"[error] {e}", file=sys.stderr)
            sys.exit(1)

    # Collect CIDRs from --cidr flags
    if args.cidr:
        cidrs.extend(args.cidr)

    # --geo with no other source: build the IP ranges from the location.
    # A region is resolved by scanning the local GeoLite2 db; a whole country
    # uses RIPE's registry allocation (one fast call).
    if geo and not has_explicit_source:
        try:
            if geo.subdivision:
                geo_cidrs = collect_with_spinner(
                    networks_for_target(geo), f"[geo] Scanning GeoLite2 for {geo.code}")
            else:
                print(f"[geo] Fetching IPv4 ranges for {geo.name} "
                      f"({geo.country_code})...", file=sys.stderr)
                geo_cidrs = get_cidrs_for_country(geo.country_code)
        except GeoError as e:
            print(f"[error] {e}", file=sys.stderr)
            sys.exit(1)
        print(f"[geo]   -> {len(geo_cidrs)} networks", file=sys.stderr)
        cidrs.extend(geo_cidrs)

    # Don't write to stdout if we estimate >1M ips
    estimated = estimate_count(cidrs)
    if not preflight_check(estimated, args.output):
        print("[!] Aborted.")
        sys.exit(0)

    # Build the IP pipeline
    ips = expand_cidrs(cidrs)

    # When --geo filters another source, match each IP against the target.
    # (As a standalone source it's already restricted to the location above.)
    if geo and has_explicit_source:
        ips = filter_by_location(ips, geo)

    # Write output
    try:
        write_ips(ips, args.output)
    except GeoError as e:
        print(f"[error] {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()