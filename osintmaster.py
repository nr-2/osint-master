#!/usr/bin/env python3
"""OSINT-Master: a passive reconnaissance CLI tool.

For educational and authorized security testing only.
"""

import argparse
import os
import sys
from datetime import datetime

from agents import name_agent, ip_agent, username_agent, domain_agent, output


if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")


ASCII_LOGO = [
    r"  ██████╗ ███████╗██╗███╗   ██╗████████╗",
    r" ██╔═══██╗██╔════╝██║████╗  ██║╚══██╔══╝",
    r" ██║   ██║███████╗██║██╔██╗ ██║   ██║   ",
    r" ██║   ██║╚════██║██║██║╚██╗██║   ██║   ",
    r" ╚██████╔╝███████║██║██║ ╚████║   ██║   ",
    r"  ╚═════╝ ╚══════╝╚═╝╚═╝  ╚═══╝   ╚═╝   ",
]

TITLE = "OSINT-MASTER"
TAGLINE = "Passive Reconnaissance & Exposure Intelligence"


def _supports_color() -> bool:
    return (
        os.getenv("NO_COLOR") is None
        and (sys.stdout.isatty() or os.getenv("FORCE_COLOR") == "1")
    )


def banner() -> str:
    """Return the startup banner with optional blue ANSI shading."""
    started = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    divider = "=" * 78
    status_lines = [
        divider,
        f" {TITLE}  -  LIVE MODE  -  Authorized Security Assessment",
        f" Started : {started}",
        f" Scope   : Full Name | IP Address | Username | Domain",
        divider,
    ]

    if not _supports_color():
        logo = "\n".join(ASCII_LOGO)
        return f"{logo}\n\n{TAGLINE}\n" + "\n".join(status_lines) + "\n"

    shades = ["\033[38;5;24m", "\033[38;5;30m", "\033[38;5;37m", "\033[38;5;44m"]
    accent = "\033[38;5;51m"
    muted = "\033[38;5;245m"
    white = "\033[38;5;255m"
    reset = "\033[0m"
    lines = [f"{shades[index % len(shades)]}{line}{reset}" for index, line in enumerate(ASCII_LOGO)]
    lines.append(f"\n{accent}{TAGLINE}{reset}")
    lines.append(f"{muted}{divider}{reset}")
    lines.append(f"{white} {TITLE}{reset}  {muted}-{reset}  {accent}LIVE MODE{reset}  {muted}-{reset}  {white}Authorized Security Assessment{reset}")
    lines.append(f"{muted} Started :{reset} {white}{started}{reset}")
    lines.append(f"{muted} Scope   :{reset} {accent}Full Name{reset} {muted}|{reset} {accent}IP Address{reset} {muted}|{reset} {accent}Username{reset} {muted}|{reset} {accent}Domain{reset}")
    lines.append(f"{muted}{divider}{reset}")
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="osintmaster",
        description="Passive OSINT reconnaissance tool.",
        add_help=True,
    )
    parser.add_argument(
        "-n", "--name",
        metavar="\"Full Name\"",
        help="Search information by full name",
    )
    parser.add_argument(
        "-i", "--ip",
        metavar="\"IP Address\"",
        help="Search information by IP address",
    )
    parser.add_argument(
        "-u", "--username",
        metavar="\"Username\"",
        help="Search information by username",
    )
    parser.add_argument(
        "-d", "--domain",
        metavar="\"Domain\"",
        help="Enumerate subdomains and check for takeover risks",
    )
    parser.add_argument(
        "-o", "--output",
        metavar="\"FileName\"",
        help="File name to save output",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    parser = build_parser()
    if "-h" in argv or "--help" in argv:
        print(banner())
        parser.print_help()
        return 0

    args = parser.parse_args(argv)

    # Map each CLI option to the agent that handles it.
    selected = [
        (args.name, "name", name_agent.run),
        (args.ip, "ip", ip_agent.run),
        (args.username, "username", username_agent.run),
        (args.domain, "domain", domain_agent.run),
    ]
    active = [(value, kind, runner) for value, kind, runner in selected if value]

    if not active:
        print(banner())
        parser.print_help()
        return 0

    # Keep reports focused: one reconnaissance mode per command.
    if len(active) > 1:
        print(banner())
        print("Error: please specify exactly one of -n, -i, -u, or -d.")
        return 1

    value, kind, runner = active[0]
    print(banner())
    print(f"Running {kind} reconnaissance...")
    result = runner(value)

    report = output.format_result(result)
    print(report)

    if args.output:
        # Save the same report shown on screen.
        output.write_report(result, args.output)
        print(f"\nData saved in {args.output}")

    return 0 if result.get("status") in ("success", "partial") else 1


if __name__ == "__main__":
    sys.exit(main())
