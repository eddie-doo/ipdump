# ipdump

Dump lists of IPs from CIDR blocks, ASNs, organization name, or geolocation


## Options

| Flag | Description |
|------|-------------|
| `--list-asns ORG` | Search ASNs by org name, print matches, exit |
| `--asn ASN` | Enumerate a specific ASN (e.g. `AS13335`). Repeatable |
| `--org ORG` | Enumerate an org's ASNs (prompts to pick on a TTY, else uses all) |
| `--cidr CIDR` | Expand a CIDR block. Repeatable. |
| `--geo LOCATION` | `City, Region, Country` (most to least specific)  |
| `--output FILE` | Write to a file instead of stdout |

## Examples

```bash
# Lookup and dump ASNs of organizations you want to enumerate
python ipdump.py --list-asns Cloudflare
python ipdump.py --asn AS13335 --asn AS209242 --output cf.txt

# Dump every ASN whose description matches 'Cloudflare'
python ipdump.py --org Cloudflare --output cloudflare.txt

# Every IP range for a country (--geo as a source)
python ipdump.py --geo Canada --output canada.txt

# Grab only IPs from the Chiraq trenches
python ipdump.py --geo "Chicago, Illinois, US" --output chicago.txt

# Cloudlfare IP's in the United States
python ipdump.py --asn AS13335 --geo "United States"

# Mix sources, pipe clean IPs
python ipdump.py --asn AS13335 --cidr 192.0.2.0/24 2>/dev/null | sort -u
```
