# ipdump

Dump lists of IPs from CIDR blocks, ASNs, organization name, or geolocation


## Options

| Flag | Description |
|------|-------------|
| `--list-asns ORG` | Search ASNs by org name, print matches, exit |
| `--list-geo QUERY` | Search country/region codes by name, print matches, exit |
| `--asn ASN` | Enumerate a specific ASN (e.g. `AS13335`). Repeatable |
| `--org ORG` | Enumerate an org's ASNs (prompts to pick on a TTY, else uses all) |
| `--cidr CIDR` | Expand a CIDR block. Repeatable. |
| `--geo CODE` | ISO country/region code, e.g. `US`, `CA`, `US-IL`, `CA-BC` |
| `--output FILE` | Write to a file instead of stdout |

`--geo` alone enumerates the country (a region code also filters to that region);
combined with `--asn`/`--org`/`--cidr` it just filters those IPs. Use `--list-geo`
to find codes.

## Examples

```bash
# Lookup and dump ASNs of organizations you want to enumerate
python ipdump.py --list-asns Cloudflare
python ipdump.py --asn AS13335 --asn AS209242 --output cf.txt

# Dump every ASN whose description matches 'Cloudflare'
python ipdump.py --org Cloudflare --output cloudflare.txt

# Look up a location code, then dump every IP range for a country
python ipdump.py --list-geo "canada"
python ipdump.py --geo CA --output canada.txt

# Grab only IPs from the Chiraq trenches
python ipdump.py --geo US-IL --output illinois.txt

# Cloudflare IP's in the United States
python ipdump.py --asn AS13335 --geo US

# Mix sources, pipe clean IPs
python ipdump.py --asn AS13335 --cidr 192.0.2.0/24 2>/dev/null | sort -u
```
