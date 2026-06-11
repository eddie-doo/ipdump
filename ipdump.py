# ipdump.py
import argparse
import sys
from sources.cidr import expand_cidrs, estimate_count
from sources.asn import search_asns, get_cidrs_for_asns, ASNLookupError
from sources.geo import filter_by_geo, GeoQuery, get_cidrs_for_country, GeoError
from output import write_ips, preflight_check, print_asn_table, prompt_asn_selection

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

    # Location (source and/or filter)
    filters = parser.add_argument_group("location")
    filters.add_argument("--geo", metavar="LOCATION",
        help="Location as 'City, Region, Country' (most to least specific), e.g. "
             "'Canada', 'Illinois, US', 'Chicago, Illinois, US'. With no other "
             "source, the country is enumerated and finer parts filter it. "
             "Combined with --asn/--org/--cidr, it just filters those IPs.")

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

    # Must provide at least one source (--geo can also act as a source)
    if not args.cidr and not args.org and not args.asn and not args.geo:
        parser.print_help()
        sys.exit(1)

    has_explicit_source = bool(args.cidr or args.org or args.asn)
    geo = GeoQuery(args.geo) if args.geo else None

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
        cidrs.extend(get_cidrs_for_asns(asn_values))

    # Collect CIDRs from --cidr flags
    if args.cidr:
        cidrs.extend(args.cidr)

    # --geo with no other source: enumerate the country's IP ranges
    if geo and not has_explicit_source:
        if not geo.country_code:
            print(f"[error] '--geo {args.geo}' has no recognizable country to "
                  f"enumerate. End the location with a country, e.g. "
                  f"'--geo \"Chicago, US\"'.", file=sys.stderr)
            sys.exit(1)
        print(f"[geo] Fetching IPv4 ranges for {geo.country_name} "
              f"({geo.country_code})...", file=sys.stderr)
        try:
            country_cidrs = get_cidrs_for_country(geo.country_code)
        except GeoError as e:
            print(f"[error] {e}", file=sys.stderr)
            sys.exit(1)
        print(f"[geo]   -> {len(country_cidrs)} prefixes", file=sys.stderr)
        cidrs.extend(country_cidrs)

    # Don't write to stdout if we estimate >1M ips
    estimated = estimate_count(cidrs)
    if not preflight_check(estimated, args.output):
        print("[!] Aborted.")
        sys.exit(0)

    # Build the IP pipeline
    ips = expand_cidrs(cidrs)

    # Filter by geo. As a source, the country is already applied so only the
    # finer parts filter; as a filter on another source, match every part.
    if geo:
        terms = geo.all_terms if has_explicit_source else geo.sub_terms
        if terms:
            ips = filter_by_geo(ips, terms)

    # Write output
    try:
        write_ips(ips, args.output)
    except GeoError as e:
        print(f"[error] {e}", file=sys.stderr)
        sys.exit(1)

if __name__ == "__main__":
    main()