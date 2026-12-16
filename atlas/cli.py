#!/usr/bin/env python3
"""
Atlas - Focused External Asset Discovery
"""

import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import List, Dict

from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich import box

from . import __version__
from .utils import clean_domain, is_valid_domain, save_json
from .enumerator import SubdomainEnumerator
from .resolver import DNSResolver
from .provider import ProviderLookup
from .prober import HTTPProber


console = Console()


def banner():
    console.print(Panel.fit(
        f"[bold cyan]Atlas[/bold cyan] [dim]v{__version__}[/dim]\n"
        "[white]Focused External Asset Discovery[/white]\n"
        "[dim]Subdomains • IPs • Providers • Basic HTTP[/dim]",
        border_style="cyan"
    ))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="atlas",
        description="Atlas - Specialized subdomain & infrastructure discovery",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  atlas example.com
  atlas example.com --no-probe
  atlas example.com -o results
  atlas example.com --sources crtsh,alienvault,hackertarget
        """
    )
    parser.add_argument("domain", help="Target domain (e.g. example.com)")
    parser.add_argument("-o", "--output", default=None,
                        help="Output directory / base name (default: output/<domain>_<timestamp>)")
    parser.add_argument("--sources", default=None,
                        help="Comma-separated sources (crtsh,alienvault,hackertarget,urlscan,rapiddns,webarchive)")
    parser.add_argument("--no-resolve", action="store_true", help="Skip DNS resolution")
    parser.add_argument("--no-probe", action="store_true", help="Skip HTTP probing")
    parser.add_argument("--no-provider", action="store_true", help="Skip provider/ASN lookup")
    parser.add_argument("-t", "--threads", type=int, default=25, help="Max concurrent workers")
    parser.add_argument("-q", "--quiet", action="store_true", help="Less verbose output")
    parser.add_argument("--version", action="version", version=f"Atlas {__version__}")
    return parser


def print_summary_table(rows: List[Dict]):
    table = Table(
        title="Discovered Assets",
        box=box.SIMPLE_HEAVY,
        show_lines=False,
        header_style="bold cyan"
    )
    table.add_column("Host", style="white", no_wrap=False)
    table.add_column("IP(s)", style="green")
    table.add_column("Provider / Org", style="yellow")
    table.add_column("HTTP", style="magenta", justify="center")
    table.add_column("Title / Server", style="dim")

    for r in rows:
        ips = ", ".join(r.get("ips", [])[:3])
        if len(r.get("ips", [])) > 3:
            ips += " ..."
        provider = r.get("provider") or "-"
        http_status = str(r.get("status") or "-")
        extra = r.get("title") or r.get("server") or ""
        if extra and len(extra) > 45:
            extra = extra[:42] + "..."

        table.add_row(
            r["host"],
            ips or "-",
            provider,
            http_status,
            extra
        )

    console.print(table)


def main():
    parser = build_parser()
    args = parser.parse_args()

    domain = clean_domain(args.domain)
    if not is_valid_domain(domain):
        console.print(f"[red]Invalid domain:[/red] {args.domain}")
        sys.exit(1)

    if not args.quiet:
        banner()
        console.print(f"[bold]Target:[/bold] {domain}\n")

    start = time.time()
    silent = args.quiet

    # ---------- 1. Enumeration ----------
    sources = None
    if args.sources:
        sources = [s.strip() for s in args.sources.split(",") if s.strip()]

    enumerator = SubdomainEnumerator(domain, silent=silent)
    subdomains = enumerator.run(sources=sources)

    if not subdomains:
        console.print("[yellow]No subdomains found.[/yellow]")
        sys.exit(0)

    # ---------- 2. DNS Resolution ----------
    resolved = []
    if not args.no_resolve:
        resolver = DNSResolver(silent=silent)
        resolved = resolver.resolve_many(subdomains, max_workers=args.threads)
    else:
        resolved = [{"host": h, "a": [], "aaaa": [], "cname": None, "alive": False} for h in subdomains]

    # Keep only alive or all? We keep all for full picture, mark alive.
    alive_hosts = [r["host"] for r in resolved if r["alive"]]
    all_ips = []
    for r in resolved:
        all_ips.extend(r["a"])

    # ---------- 3. Provider Lookup ----------
    provider_map = {}
    if not args.no_provider and all_ips:
        provider = ProviderLookup(silent=silent)
        provider_map = provider.lookup_many(all_ips, max_workers=min(10, args.threads))

    # ---------- 4. HTTP Probe ----------
    probe_map = {}
    if not args.no_probe:
        # Probe alive hosts primarily, but also try unresolved ones lightly? 
        # Better: probe only resolved hosts to reduce noise.
        to_probe = alive_hosts if alive_hosts else subdomains[:50]  # safety limit if no resolve
        prober = HTTPProber(silent=silent)
        probe_results = prober.probe_many(to_probe, max_workers=args.threads)
        probe_map = {p["host"]: p for p in probe_results}

    # ---------- Build final records ----------
    final = []
    for r in resolved:
        host = r["host"]
        ips = r["a"]
        provider_name = None
        if ips and provider_map:
            # take first IP's provider
            info = provider_map.get(ips[0], {})
            provider_name = info.get("org") or info.get("asn_description")

        probe = probe_map.get(host, {})

        final.append({
            "host": host,
            "ips": ips,
            "aaaa": r.get("aaaa", []),
            "cname": r.get("cname"),
            "alive_dns": r["alive"],
            "provider": provider_name,
            "asn": provider_map.get(ips[0], {}).get("asn") if ips else None,
            "country": provider_map.get(ips[0], {}).get("country") if ips else None,
            "status": probe.get("status"),
            "title": probe.get("title"),
            "server": probe.get("server"),
            "final_url": probe.get("final_url"),
            "alive_http": probe.get("alive_http", False),
        })

    # Sort: alive first, then alphabetically
    final.sort(key=lambda x: (not x["alive_dns"], x["host"]))

    # ---------- Output ----------
    elapsed = time.time() - start

    if not args.quiet:
        console.print()
        print_summary_table(final)
        console.print()
        console.print(f"[green]Total subdomains:[/green] {len(final)}")
        console.print(f"[green]DNS alive:[/green]     {sum(1 for x in final if x['alive_dns'])}")
        console.print(f"[green]HTTP alive:[/green]    {sum(1 for x in final if x['alive_http'])}")
        console.print(f"[green]Time:[/green]          {elapsed:.1f}s")

    # Save results
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    if args.output:
        out_base = Path(args.output)
    else:
        out_dir = Path("output")
        out_dir.mkdir(exist_ok=True)
        out_base = out_dir / f"{domain}_{timestamp}"

    # JSON full
    json_path = Path(str(out_base) + ".json")
    save_json({
        "domain": domain,
        "timestamp": datetime.now().isoformat(),
        "stats": {
            "total": len(final),
            "dns_alive": sum(1 for x in final if x["alive_dns"]),
            "http_alive": sum(1 for x in final if x["alive_http"]),
            "elapsed_seconds": round(elapsed, 2),
        },
        "results": final,
    }, str(json_path))

    # Simple text list of hosts
    txt_path = Path(str(out_base) + ".txt")
    with open(txt_path, "w", encoding="utf-8") as f:
        for item in final:
            f.write(item["host"] + "\n")

    if not args.quiet:
        console.print(f"\n[dim]Saved:[/dim] {json_path}")
        console.print(f"[dim]Saved:[/dim] {txt_path}")

    console.print("\n[bold green]Done.[/bold green]")


if __name__ == "__main__":
    main()
