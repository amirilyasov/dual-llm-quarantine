#!/usr/bin/env python3
"""Command-line interface for dual-llm-quarantine."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path

from .allowlist import load_allowlist_file
from .pipeline import DualLLMQuarantinePipeline, InboundMessage, RuleBasedMockQuarantineModel


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="dual-llm-quarantine",
        description="Fail-closed TTL sender allowlist & Dual-LLM prompt-injection quarantine CLI.",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    sp_allow = sub.add_parser("allowlist-check", help="Evaluate sender allowlist TTL expirations.")
    sp_allow.add_argument("--config", required=True, help="Path to approved_senders JSON config")
    sp_allow.add_argument("--as-of", default=None, help="Optional YYYY-MM-DD evaluation date")

    sp_demo = sub.add_parser("demo-triage", help="Run offline quarantine pipeline with the built-in mock model.")
    sp_demo.add_argument("--config", required=True, help="Path to approved_senders JSON config")
    sp_demo.add_argument("--from-header", required=True)
    sp_demo.add_argument("--subject", required=True)
    sp_demo.add_argument("--body", required=True)
    sp_demo.add_argument("--as-of", default=None)

    return p.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    try:
        as_of = date.fromisoformat(args.as_of) if getattr(args, "as_of", None) else None
        report = load_allowlist_file(Path(args.config), as_of=as_of)

        if args.cmd == "allowlist-check":
            out = {
                "approved": [p.__dict__ for p in report.approved.values()],
                "expiring_soon": [p.__dict__ for p in report.expiring_soon],
                "expired": [p.__dict__ for p in report.expired],
            }
            print(json.dumps(out, indent=2))
            return 0

        if args.cmd == "demo-triage":
            pipe = DualLLMQuarantinePipeline(report, RuleBasedMockQuarantineModel())
            msg = InboundMessage(
                message_id="demo-msg-001",
                from_header=args.from_header,
                subject=args.subject,
                body=args.body,
            )
            res = pipe.process(msg)
            print(json.dumps(res, indent=2))
            return 0 if res["accepted"] and res["reason"] != "blocked_injection" else 2

        return 1
    except Exception as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
