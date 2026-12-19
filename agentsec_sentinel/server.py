"""MCP server exposing the agentsec-sentinel detection tools.

Tools:
- scan_prompt       — prompt-injection check for a piece of text
- scan_mcp_config   — security audit of MCP config file(s)
- scan_skill_dir    — security audit of a skill / agent directory
- scan_all          — one-shot universal check (auto-detects target kind)

All engines run fully offline with zero network access. Optional deep
engines (ML semantic detection, infra fingerprinting) are used only if
their packages are importable; otherwise the tools degrade gracefully.
"""

from __future__ import annotations

import json
import os
from typing import Any

from mcp.server.fastmcp import FastMCP

from .engine import ENGINE_VERSION
from .engine import mcp_config_rules, prompt_rules, skill_dir_rules
from .engine.report import ScanReport

mcp = FastMCP("agentsec-sentinel")

_DEEP_AVAILABLE: list[str] = []
try:  # optional: ML semantic prompt detection
    import prompt_shield  # noqa: F401
    _DEEP_AVAILABLE.append("prompt_shield")
except Exception:  # pragma: no cover
    pass
try:  # optional: infra fingerprint / deep skill scan
    import aig  # type: ignore  # noqa: F401
    _DEEP_AVAILABLE.append("aig")
except Exception:  # pragma: no cover
    pass


def _report(tool: str, target: str, findings, scanned: dict[str, Any] | None = None) -> str:
    report = ScanReport(tool=tool, target=target, hits=list(findings),
                        scanned=scanned or {}).finalize()
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2)


@mcp.tool()
def scan_prompt(text: str) -> str:
    """Check a piece of text for prompt-injection attacks.

    Detects 10 attack families (instruction override, delimiter injection,
    context termination, exfiltration, role hijack, tool misuse, encoded
    payloads, rendered exfiltration, untrusted-origin smuggling, etc.).
    Fully offline. Returns a structured JSON report with action
    (PASS/WARN/BLOCK), overall_risk_score and per-hit remediation advice.
    """
    findings = prompt_rules.scan_text(text)
    return _report("scan_prompt", "text", findings)


@mcp.tool()
def scan_mcp_config(path: str) -> str:
    """Audit MCP configuration file(s) for security risks.

    Accepts a JSON config file path or a directory containing .json
    configs. Flags shell chaining, remote-script execution, plaintext
    secrets in env blocks, insecure http:// transports and unpinned
    npx fetches. Fully offline, no scanner token required.
    """
    if not os.path.exists(path):
        return json.dumps({"error": f"path not found: {path}",
                           "engine_version": ENGINE_VERSION}, ensure_ascii=False)
    findings, scanned = mcp_config_rules.scan_config_path(path)
    return _report("scan_mcp_config", path, findings, scanned)


@mcp.tool()
def scan_skill_dir(path: str) -> str:
    """Audit a skill / agent project directory for security issues.

    Walks text files and flags destructive commands, remote-script
    execution, hardcoded credentials and key material, insecure defaults
    (TLS verification off, wildcard CORS, 0.0.0.0 binds) and
    prompt-injection language inside instruction files. Fully offline.
    """
    if not os.path.isdir(path):
        return json.dumps({"error": f"not a directory: {path}",
                           "engine_version": ENGINE_VERSION}, ensure_ascii=False)
    findings, scanned = skill_dir_rules.scan_directory(path)
    return _report("scan_skill_dir", path, findings, scanned)


@mcp.tool()
def scan_all(path: str = "", text: str = "") -> str:
    """One-shot universal security check (the 'scan everything' entry).

    Provide a filesystem path (config file, skill directory, or a parent
    directory — the kind is auto-detected) and/or raw text to check.
    Runs every applicable engine and returns one combined JSON report.
    Optional deep engines are used when installed; otherwise the check
    degrades to the built-in offline rules.
    """
    combined_findings = []
    scanned: dict[str, Any] = {"deep_engines": _DEEP_AVAILABLE or ["none"]}

    if text:
        combined_findings.extend(prompt_rules.scan_text(text))
        scanned["text_checked"] = True

    if path:
        if not os.path.exists(path):
            return json.dumps({"error": f"path not found: {path}",
                               "engine_version": ENGINE_VERSION}, ensure_ascii=False)
        if os.path.isdir(path):
            # If it looks like a skill/agent project, deep-scan the tree;
            # also audit any JSON configs found inside.
            s_findings, s_meta = skill_dir_rules.scan_directory(path)
            combined_findings.extend(s_findings)
            c_findings, c_meta = mcp_config_rules.scan_config_path(path)
            combined_findings.extend(c_findings)
            scanned["skill_dir"] = s_meta
            scanned["mcp_config"] = c_meta
        elif path.endswith(".json"):
            c_findings, c_meta = mcp_config_rules.scan_config_path(path)
            combined_findings.extend(c_findings)
            scanned["mcp_config"] = c_meta
        else:
            # Single text file: run prompt rules over its content
            try:
                with open(path, "r", encoding="utf-8", errors="replace") as fh:
                    content = fh.read(512 * 1024)
                combined_findings.extend(prompt_rules.scan_text(content, location=path))
                scanned["text_file"] = path
            except OSError as exc:
                scanned["error"] = str(exc)[:200]

    return _report("scan_all", path or "text", combined_findings, scanned)


def main() -> None:
    mcp.run()


if __name__ == "__main__":
    main()
