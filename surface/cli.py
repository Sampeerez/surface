"""surface: attack-surface discovery CLI — subdomains, resolved IPs, live hosts."""
from __future__ import annotations

import argparse
import sys

from . import deps
from .console import Colors as C
from .console import eprint
from .pipeline import discover
from .report import print_report, write_json

_EPILOG = """\
Authorized targets only. This tool actively queries third-party DNS resolvers and the target's
own HTTP(S) services. Only point it at domains/IPs you own or are explicitly authorized to test.

Examples:
  surface example.com
  surface example.com --json-out example.json
  surface 93.184.216.34
  surface https://example.com/some/path
"""


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="surface",
        description="Discover subdomains, resolved IPs and live hosts for a domain/IP/URL, "
                    "using free sources only (assetfinder, subfinder, Wayback Machine, dnsx, httpx).",
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("target", help="domain, IP, or URL to map")
    p.add_argument("--json-out", metavar="PATH", help="write the full result as JSON to this path")
    p.add_argument("--no-wayback", action="store_true", help="skip Wayback Machine hostname mining")
    p.add_argument("--no-autoinstall", action="store_true",
                   help="don't try to install missing tools via brew/go")
    p.add_argument("--no-color", action="store_true", help="disable ANSI colors")
    p.add_argument("--assetfinder-timeout", type=int, default=120, metavar="SEC")
    p.add_argument("--subfinder-timeout", type=int, default=180, metavar="SEC")
    p.add_argument("--dns-timeout", type=int, default=180, metavar="SEC")
    p.add_argument("--http-timeout", type=int, default=240, metavar="SEC")
    p.add_argument("--wayback-timeout", type=int, default=30, metavar="SEC")
    return p


def _prepare_dependencies() -> None:
    eprint(f"{C.CY}Preparing dependencies...{C.END}")
    for name, (_spec, binary, strategy, hint) in deps.TOOLS.items():
        if deps.which(binary):
            continue
        eprint(f"{C.CY}  installing {name} ({strategy})...{C.END}")
        ok, _ = deps.ensure_tool(name)
        if ok:
            eprint(f"{C.G}  {name} installed.{C.END}")
        else:
            eprint(f"{C.Y}  {name} unavailable — that stage will be skipped. Manual install: "
                   f"{hint}{C.END}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    C.auto(args.no_color)

    eprint(f"{C.CY}{C.BOLD}surface{C.END}{C.CY} — attack-surface discovery. "
           f"Authorized targets only.{C.END}")
    if not args.no_autoinstall:
        _prepare_dependencies()

    def on_progress(stage: str) -> None:
        eprint(f"{C.DIM}-> {stage}{C.END}")

    result = discover(
        args.target,
        dns_timeout=args.dns_timeout,
        http_timeout=args.http_timeout,
        assetfinder_timeout=args.assetfinder_timeout,
        subfinder_timeout=args.subfinder_timeout,
        wayback_timeout=args.wayback_timeout,
        use_wayback=not args.no_wayback,
        on_progress=on_progress,
    )

    print_report(result)
    if args.json_out:
        write_json(result, args.json_out)
        eprint(f"{C.GR}JSON written to {args.json_out}{C.END}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
