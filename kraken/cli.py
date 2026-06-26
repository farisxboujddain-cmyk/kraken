#!/usr/bin/env python3
"""Kraken Cyber Defense Platform — CLI interface."""

import argparse
import json
import sys

from kraken import __title__, __version__
from kraken.models import SourceType
from kraken.pipeline import KrakenPipeline

RED = "\033[91m"
YELLOW = "\033[93m"
GREEN = "\033[92m"
BLUE = "\033[94m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"
DIM = "\033[2m"

SEVERITY_COLOR = {
    "CRITICAL": RED + BOLD,
    "HIGH": RED,
    "MEDIUM": YELLOW,
    "LOW": CYAN,
}
SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH": "🟠",
    "MEDIUM": "🟡",
    "LOW": "🔵",
}


def print_banner():
    print(f"""
{CYAN}{BOLD}
╔══════════════════════════════════════════════════════════════╗
║  🐙  KRAKEN CYBER DEFENSE PLATFORM  🐙                       ║
║  Multi-Language Vulnerability & Code Analysis                ║
║  مركز تحليل الأكواد — Kraken Code Analysis Center          ║
╚══════════════════════════════════════════════════════════════╝
{RESET}{DIM}v{__version__}{RESET}
""")


def print_report(report):
    print_banner()

    if not report.findings:
        print(f"\n{GREEN}{BOLD}✅ No vulnerabilities found in: {report.target}{RESET}\n")
        return

    print(f"\n{BOLD}📊 Scan Summary / ملخص الفحص:{RESET}")
    print(f"   📁 Target: {report.target}")
    print(f"   🔍 Total findings: {BOLD}{len(report.findings)}{RESET}")
    print(f"   📦 Source type: {report.source_type}\n")

    for sev, count in sorted(report.stats.items(), key=lambda x: {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}.get(x[0], 99)):
        color = SEVERITY_COLOR.get(sev, "")
        emoji = SEVERITY_EMOJI.get(sev, "•")
        print(f"   {emoji} {color}{sev}{RESET}: {count}")

    print(f"\n{BOLD}🔧 Engines:{RESET} SAST | SCA | API Scanner | ML Detector")
    print(f"{BOLD}{'─' * 60}{RESET}")

    current_file = None
    for f in report.findings:
        if f.file != current_file:
            current_file = f.file
            print(f"\n{BLUE}{BOLD}📄 {f.file}{RESET}")
            print(f"{DIM}{'─' * 50}{RESET}")

        color = SEVERITY_COLOR.get(f.severity, "")
        emoji = SEVERITY_EMOJI.get(f.severity, "•")
        cve_tag = f" [{', '.join(f.cve_refs)}]" if f.cve_refs else ""

        print(f"\n  {emoji} {color}{BOLD}[{f.rule_id}] {f.name}{RESET} ({f.engine}){cve_tag}")
        print(f"  {DIM}Line {f.line}:{RESET} {f.code.strip()}")
        print(f"  {YELLOW}⚠  {f.message}{RESET}")
        print(f"  {GREEN}✅ Fix: {f.example_fix}{RESET}")

    print(f"\n{BOLD}📋 Recommendations:{RESET}")
    for rec in report.recommendations[:10]:
        print(f"   • {rec}")

    cicd = report.integrations.get("cicd", {})
    print(f"\n{BOLD}🔗 CI/CD Status:{RESET} {cicd.get('status', 'unknown').upper()} — {cicd.get('summary', '')}")
    print(f"\n{BOLD}{'─' * 60}{RESET}")
    print(f"\n{BOLD}🏁 Scan complete — {len(report.findings)} issues found{RESET}\n")


def main():
    parser = argparse.ArgumentParser(
        description=f"{__title__} — Security scanning CLI",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  kraken scan ./my-project
  kraken scan app.py --json report.json
  kraken scan ./docker-app --type docker
  kraken serve --port 8080
        """,
    )
    parser.add_argument("--version", action="version", version=f"Kraken {__version__}")

    sub = parser.add_subparsers(dest="command")

    scan_p = sub.add_parser("scan", help="Run security scan on target")
    scan_p.add_argument("target", help="File, directory, or artifact path")
    scan_p.add_argument("--type", choices=["source", "docker", "binary"], default=None)
    scan_p.add_argument("--json", dest="json_out", help="Export report to JSON file")
    scan_p.add_argument("--engines", default="sast,sca,api,ml", help="Comma-separated engines")
    scan_p.add_argument("--sarif", help="Export SARIF report")

    serve_p = sub.add_parser("serve", help="Start web dashboard and API")
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8080)

    args = parser.parse_args()

    if args.command == "serve":
        from kraken.api import run_server
        run_server(host=args.host, port=args.port)
        return

    if args.command != "scan":
        parser.print_help()
        sys.exit(1)

    type_map = {
        "source": SourceType.SOURCE_CODE,
        "docker": SourceType.DOCKER,
        "binary": SourceType.BINARY,
    }
    source_type = type_map.get(args.type) if args.type else None
    engines = [e.strip() for e in args.engines.split(",")]

    pipeline = KrakenPipeline(engines=engines)
    print(f"{DIM}⏳ Kraken scanning...{RESET}")
    report = pipeline.scan(args.target, source_type)

    if args.json_out:
        pipeline.integrations.to_json_file(report, args.json_out)
        print(f"{GREEN}Report saved to {args.json_out}{RESET}")

    if args.sarif:
        with open(args.sarif, "w", encoding="utf-8") as f:
            json.dump(report.integrations.get("sarif", {}), f, indent=2)
        print(f"{GREEN}SARIF saved to {args.sarif}{RESET}")

    print_report(report)

    cicd = report.integrations.get("cicd", {})
    sys.exit(cicd.get("exit_code", 0))


if __name__ == "__main__":
    main()
