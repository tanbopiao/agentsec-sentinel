"""Command-line interface: agentsec-sentinel <scan_prompt|scan_mcp_config|scan_skill_dir|scan_all>"""

from __future__ import annotations

import argparse
import json
import os
import sys

from .engine import mcp_config_rules, prompt_rules, skill_dir_rules
from .engine.report import ScanReport


def _emit(tool: str, target: str, findings, scanned=None) -> int:
    report = ScanReport(tool=tool, target=target, hits=list(findings),
                        scanned=scanned or {}).finalize()
    print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2))
    return 1 if report.action == "BLOCK" else 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="agentsec-sentinel",
        description="Universal agent security self-check toolkit (offline).")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p1 = sub.add_parser("scan_prompt", help="check text for prompt injection")
    p1.add_argument("text", nargs="?", help="text to check (or '-' for stdin)")

    p2 = sub.add_parser("scan_mcp_config", help="audit MCP config file(s)")
    p2.add_argument("path")

    p3 = sub.add_parser("scan_skill_dir", help="audit a skill/agent directory")
    p3.add_argument("path")

    p4 = sub.add_parser("scan_all", help="one-shot universal check")
    p4.add_argument("--path", default="")
    p4.add_argument("--text", default="")

    args = parser.parse_args(argv)

    if args.cmd == "scan_prompt":
        text = sys.stdin.read() if (not args.text or args.text == "-") else args.text
        return _emit("scan_prompt", "text", prompt_rules.scan_text(text))

    if args.cmd == "scan_mcp_config":
        if not os.path.exists(args.path):
            print(json.dumps({"error": f"path not found: {args.path}"}))
            return 2
        findings, scanned = mcp_config_rules.scan_config_path(args.path)
        return _emit("scan_mcp_config", args.path, findings, scanned)

    if args.cmd == "scan_skill_dir":
        if not os.path.isdir(args.path):
            print(json.dumps({"error": f"not a directory: {args.path}"}))
            return 2
        findings, scanned = skill_dir_rules.scan_directory(args.path)
        return _emit("scan_skill_dir", args.path, findings, scanned)

    if args.cmd == "scan_all":
        findings = []
        scanned: dict = {}
        if args.text:
            findings.extend(prompt_rules.scan_text(args.text))
        if args.path and os.path.isdir(args.path):
            f, meta = skill_dir_rules.scan_directory(args.path)
            findings.extend(f)
            scanned["skill_dir"] = meta
            f2, meta2 = mcp_config_rules.scan_config_path(args.path)
            findings.extend(f2)
            scanned["mcp_config"] = meta2
        elif args.path and os.path.exists(args.path):
            f, meta = mcp_config_rules.scan_config_path(args.path)
            findings.extend(f)
            scanned["mcp_config"] = meta
        return _emit("scan_all", args.path or "text", findings, scanned)

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
