# sources/cidr.py
import ipaddress
from typing import Generator

# Expands a CIDR block into individual IP address strings.
# Yields 1 IP at a time to avoid loading millions into memory
def expand_cidr(cidr: str) -> Generator[str, None, None]:
    # normalize when host bits aren't set
    network = ipaddress.IPv4Network(cidr, strict=False)

    for ip in network:
        yield str(ip)

# Expand a list of CIDR blocks w/ expand_cidr()
def expand_cidrs(cidrs: list[str]) -> Generator[str, None, None]:
    for cidr in cidrs:
        yield from expand_cidr(cidr)

# Estimate total IP count from a list of CIDRs without expanding them
def estimate_count(cidrs: list[str]) -> int:
    total = 0
    for cidr in cidrs:
        try:
            network = ipaddress.IPv4Network(cidr, strict=False)
            total += network.num_addresses
        except ValueError:
            pass
    return total