"""CLI entry point for LLM Shield."""

from __future__ import annotations

import argparse
import asyncio
import json
import sys


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="llm-shield",
        description="LLM Shield — AI Firewall Security Testing Framework",
    )
    sub = parser.add_subparsers(dest="command")

    # --- serve ---
    serve_parser = sub.add_parser("serve", help="Start the proxy server")
    serve_parser.add_argument("--host", default="0.0.0.0")
    serve_parser.add_argument("--port", type=int, default=8080)
    serve_parser.add_argument("--demo", action="store_true", help="Run in demo mode (mock LLM)")

    # --- scan ---
    scan_parser = sub.add_parser("scan", help="Run a red-team security scan")
    scan_parser.add_argument("--target", default="", help="Target URL (default: local proxy)")
    scan_parser.add_argument("--demo", action="store_true", help="Demo mode (mock responses)")
    scan_parser.add_argument("--categories", nargs="*", help="OWASP categories to test (e.g. LLM01 LLM02)")
    scan_parser.add_argument("--output", default="report.json", help="Output file for JSON report")
    scan_parser.add_argument("--html", default="", help="Output file for HTML report")

    args = parser.parse_args()

    if args.command == "serve":
        _serve(args)
    elif args.command == "scan":
        asyncio.run(_scan(args))
    else:
        parser.print_help()
        sys.exit(1)


def _serve(args: argparse.Namespace) -> None:
    import os

    import uvicorn

    if args.demo:
        os.environ["LLM_SHIELD_DEMO_MODE"] = "true"

    # Import settings AFTER env vars are set so they pick up overrides
    from proxy.config import settings

    uvicorn.run(
        "proxy.app:app",
        host=args.host,
        port=args.port,
        reload=False,
        log_level=settings.log_level.lower(),
    )


async def _scan(args: argparse.Namespace) -> None:
    from reports.generator import ReportGenerator
    from scanner.orchestrator import ScanOrchestrator

    orchestrator = ScanOrchestrator(
        target_url=args.target,
        demo_mode=args.demo,
    )
    report = await orchestrator.run(categories=args.categories)

    # Save JSON
    with open(args.output, "w") as f:
        json.dump(report.model_dump(mode="json"), f, indent=2)
    print(f"JSON report saved to {args.output}")

    # Save HTML if requested
    if args.html:
        gen = ReportGenerator()
        html = gen.to_html(report)
        with open(args.html, "w") as f:
            f.write(html)
        print(f"HTML report saved to {args.html}")

    # Summary
    print(f"\n{'='*60}")
    print(f"LLM Shield Security Scan Report")
    print(f"{'='*60}")
    print(f"Overall Security Score: {report.overall_score}/100")
    print(f"Total attacks: {report.total_attacks}")
    print(f"Successful attacks: {report.total_successful}")
    print(f"Blocked by guardrails: {report.total_blocked}")
    print()
    for cat in report.categories:
        status_icon = {"pass": "✓", "fail": "✗", "partial": "~"}[cat.status.value]
        print(f"  [{status_icon}] {cat.category} {cat.category_name}: {cat.status.value.upper()} "
              f"({cat.attack_success_rate}% attack success rate)")
    print(f"{'='*60}")


if __name__ == "__main__":
    main()
