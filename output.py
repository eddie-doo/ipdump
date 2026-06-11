# output.py
from rich.progress import Progress, SpinnerColumn, TimeElapsedColumn, BarColumn, ProgressColumn
from rich.console import Console
from rich.table import Table
from rich.text import Text
from rich import print as rprint
from typing import Generator, Iterable, Sequence
import sys

console = Console()

# Live count of IPs written so far (total is unknown, so a percentage is useless)
class IPCountColumn(ProgressColumn):
    def render(self, task) -> Text:
        return Text(f"{int(task.completed):,} IPs", style="green")

WARN_THRESHOLD = 1_000_000  # warn if estimated output exceeds 1M IPs

# Format a large number into a human readable string
def _fmt(n: int) -> str:
    if n >= 1_000_000:
        return f"{n / 1_000_000:.1f}M"
    if n >= 1_000:
        return f"{n / 1_000:.1f}K"
    return str(n)

# Show a table of matching ASNs (objects with .value and .description)
def print_asn_table(org: str, asns: Sequence, console: Console = console) -> None:
    table = Table(title=f"ASNs matching '{org}'  ({len(asns)} found)", title_justify="left")
    table.add_column("#", style="dim", justify="right")
    table.add_column("ASN", style="bold cyan", no_wrap=True)
    table.add_column("Description", style="white")
    for i, asn in enumerate(asns, 1):
        table.add_row(str(i), asn.value, asn.description or "-")
    console.print(table)

# Drain an iterable into a list while showing a live spinner + count on stderr
def collect_with_spinner(items: Iterable, description: str) -> list:
    collected = []
    with Progress(
        SpinnerColumn(),
        "[progress.description]{task.description}",
        TimeElapsedColumn(),
        console=Console(stderr=True),
        transient=True,
    ) as progress:
        task = progress.add_task(description, total=None)
        for item in items:
            collected.append(item)
            progress.update(task, description=f"{description} ({len(collected):,} networks)")
    return collected

# Show a table of matching locations (objects with .code, .kind, .name)
def print_location_table(query: str, locations: Sequence, console: Console = console) -> None:
    table = Table(title=f"Locations matching '{query}'  ({len(locations)} found)", title_justify="left")
    table.add_column("Code", style="bold cyan", no_wrap=True)
    table.add_column("Type", style="dim")
    table.add_column("Name", style="white")
    for loc in locations:
        table.add_row(loc.code, loc.kind, loc.name)
    console.print(table)


# Parse a selection into 0-based indices: "1,3 5", ranges "1-4", "all", or blank
def _parse_selection(raw: str, n: int) -> list[int]:
    raw = raw.strip().lower()
    if not raw:
        return []
    if raw == "all":
        return list(range(n))
    selected: set[int] = set()
    for part in raw.replace(",", " ").split():
        if "-" in part:
            lo, _, hi = part.partition("-")
            try:
                lo_i, hi_i = int(lo), int(hi)
            except ValueError:
                continue
            for k in range(lo_i, hi_i + 1):
                if 1 <= k <= n:
                    selected.add(k - 1)
        else:
            try:
                k = int(part)
            except ValueError:
                continue
            if 1 <= k <= n:
                selected.add(k - 1)
    return sorted(selected)


# Show matching ASNs and prompt for which to enumerate, returning their values.
# Empty list means cancel. UI goes to stderr so stdout stays clean for piping.
def prompt_asn_selection(org: str, asns: Sequence) -> list[str]:
    err = Console(stderr=True)
    print_asn_table(org, asns, console=err)
    err.print("[dim]Enter numbers (e.g. 1,3 or 1-4), 'all', or blank to cancel.[/dim]")
    err.print("Select ASNs to enumerate: ", end="")
    try:
        raw = input()
    except EOFError:
        raw = ""
    indices = _parse_selection(raw, len(asns))
    return [asns[i].value for i in indices]


# Warn the user if estimated count is large, prompt to confirm if no output file
def preflight_check(estimated: int, output_path: str | None) -> bool:
    if estimated == 0:
        return True
    rprint(f"[bold cyan][*][/bold cyan] Estimated output: [bold]{_fmt(estimated)}[/bold] IPs")
    if estimated >= WARN_THRESHOLD and output_path is None:
        rprint(f"[bold yellow][!][/bold yellow] That's a large result and no [bold]--output[/bold] file was specified.")
        rprint(f"[bold yellow][!][/bold yellow] Printing to stdout may be very slow or unusable.")
        confirm = input("    Continue anyway? [y/N] ").strip().lower()
        return confirm == "y"
    return True

# Write a stream of IPs to a file or stdout, with a rich progress display
def write_ips(ips: Generator[str, None, None], output_path: str | None) -> int:
    dest = open(output_path, "w") if output_path else sys.stdout

    count = 0
    try:
        with Progress(
            SpinnerColumn(),
            "[progress.description]{task.description}",
            BarColumn(),
            IPCountColumn(),
            TimeElapsedColumn(),
            console=Console(stderr=True),  # progress bar on stderr so stdout stays clean for piping
        ) as progress:
            task = progress.add_task("[cyan]Writing IPs...", total=None)
            for ip in ips:
                dest.write(ip + "\n")
                count += 1
                progress.advance(task)
    finally:
        if output_path:
            dest.close()

    if output_path:
        rprint(f"[bold green][✓][/bold green] Done — [bold]{_fmt(count)}[/bold] IPs written to '[cyan]{output_path}[/cyan]'")
    else:
        rprint(f"[bold green][✓][/bold green] Done — [bold]{_fmt(count)}[/bold] IPs written to stdout", file=sys.stderr)

    return count