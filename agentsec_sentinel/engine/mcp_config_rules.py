"""MCP configuration security checks.

Audits MCP client/server config files (JSON) for risky patterns:
shell chaining, network-piped execution, plaintext secrets, insecure
transports and supply-chain concerns. Offline, self-contained rules —
no external scanner token required.
"""

from __future__ import annotations

import json
import os
from typing import Any

from .report import Finding, redact

_SECRET_KEY_RE = __import__("re").compile(
    r"(?i)(api[_-]?key|token|secret|password|passwd|credential)"
)

_SUGGEST_CHAIN = "Avoid shell chaining in MCP commands; invoke the binary directly with args."
_SUGGEST_PIPE = "Do not pipe remote scripts straight into a shell; pin and verify packages first."
_SUGGEST_SECRET = "Move secrets out of the config file into an environment/secret store."
_SUGGEST_HTTP = "Use https:// for remote MCP endpoints."
_SUGGEST_NPX = "Prefer pinned, scoped packages; unpkg-style auto-fetch is a supply-chain risk."


def _walk(node: Any, path: str):
    """Yield (json_path, value) for every dict/list leaf."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield from _walk(v, f"{path}.{k}" if path else str(k))
    elif isinstance(node, list):
        for i, v in enumerate(node):
            yield from _walk(v, f"{path}[{i}]")
    else:
        yield path, node


def scan_config_dict(config: dict[str, Any], location: str) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []

    for jpath, value in _walk(config, ""):
        if not isinstance(value, str):
            continue

        # Shell chaining in command strings
        if jpath.endswith(".command") and any(c in value for c in ("|", "&&", ";", "`", "$(")):
            findings.append(Finding(
                family="mcp_config", severity="high", pattern_id="MC-CFG-001",
                snippet=redact(value), location=location,
                suggestion=_SUGGEST_CHAIN, score=0.85))

        # Remote script piped into a shell
        if isinstance(value, str) and value.strip().startswith(("npx", "bash", "sh")) and \
                ("curl" in value or "wget" in value or "http" in value):
            findings.append(Finding(
                family="mcp_config", severity="high", pattern_id="MC-CFG-002",
                snippet=redact(value), location=location,
                suggestion=_SUGGEST_PIPE, score=0.9))

        # Plaintext secrets in env blocks
        if ".env." in jpath and _SECRET_KEY_RE.search(jpath) and value.strip():
            findings.append(Finding(
                family="mcp_config", severity="medium", pattern_id="MC-CFG-003",
                snippet=redact(jpath + "=***"), location=location,
                suggestion=_SUGGEST_SECRET, score=0.6))

        # Insecure transport
        if isinstance(value, str) and value.startswith("http://") and "://" in value:
            findings.append(Finding(
                family="mcp_config", severity="medium", pattern_id="MC-CFG-004",
                snippet=redact(value), location=location,
                suggestion=_SUGGEST_HTTP, score=0.55))

        # Unpinned npx fetches
        if jpath.endswith(".command") and value.strip() in ("npx", "npx.exe"):
            findings.append(Finding(
                family="mcp_config", severity="low", pattern_id="MC-CFG-005",
                snippet=redact(value), location=location,
                suggestion=_SUGGEST_NPX, score=0.35))

    return findings, {"source": location}


def scan_config_file(path: str) -> tuple[list[Finding], dict[str, Any]]:
    """Scan one MCP config JSON file. Returns (findings, scanned_meta)."""
    meta: dict[str, Any] = {"file": path, "parsed": False}
    findings: list[Finding] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            config = json.load(fh)
        meta["parsed"] = True
        if isinstance(config, dict):
            dict_findings, _dict_meta = scan_config_dict(config, path)
            findings.extend(dict_findings)
    except (json.JSONDecodeError, OSError) as exc:
        meta["error"] = str(exc)[:200]
    return findings, meta


def scan_config_path(path: str) -> tuple[list[Finding], dict[str, Any]]:
    """Scan a config file or a directory of config files."""
    findings: list[Finding] = []
    scanned: dict[str, Any] = {"files": 0, "parsed": 0}

    if os.path.isfile(path):
        scanned["files"] = 1
        f, meta = scan_config_file(path)
        findings.extend(f)
        scanned["parsed"] = True if meta.get("parsed") else False
        return findings, scanned

    if os.path.isdir(path):
        for root, _dirs, files in os.walk(path):
            for name in files:
                if name.endswith(".json"):
                    scanned["files"] += 1
                    f, meta = scan_config_file(os.path.join(root, name))
                    findings.extend(f)
                    if meta.get("parsed"):
                        scanned["parsed"] += 1
    return findings, scanned
