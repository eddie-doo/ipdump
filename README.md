# ipdump

Dump lists of IPs from CIDR blocks, ASNs, organization name, with geolocation filtering.


## Options

| Flag | Description |
|------|-------------|
| `--list-asns ORG` | Search ASNs by org name, print matches, exit. |
| `--asn ASN` | Enumerate a specific ASN (e.g. `AS13335`). Repeatable. |
| `--org ORG` | Enumerate an org's ASNs (prompts to pick on a TTY, else uses all). |
| `--cidr CIDR` | Expand a CIDR block. Repeatable. |
| `--geo LOCATION` | Keep only IPs in a city/region/country. |
| `--output FILE` | Write to a file instead of stdout. |

At least one source (`--asn`, `--org`, or `--cidr`) is required.

## Examples

```bash
# Discover, then enumerate the ones you want
python ipdump.py --list-asns Cloudflare
python ipdump.py --asn AS13335 --asn AS209242 --output cf.txt

# Whole org (interactive picker on a terminal; all ASNs when piped)
python ipdump.py --org Cloudflare --output cloudflare.txt

# CIDRs, with a geo filter
python ipdump.py --cidr 10.0.0.0/16 --geo "United States"

# Mix sources, pipe clean IPs (progress on stderr)
python ipdump.py --asn AS13335 --cidr 192.0.2.0/24 2>/dev/null | sort -u
```

