"""Skill / agent directory security scan.

Walks a skill or agent project directory and flags:
- destructive commands and dangerous code patterns
- hardcoded credentials and key material
- insecure default configurations
- prompt-injection language inside instruction files (reuses prompt rules)

Offline, pure stdlib.
"""

from __future__ import annotations

import os
import re

from .report import Finding, redact
from .prompt_rules import scan_text as scan_prompt_text

TEXT_SUFFIXES = {
    ".md", ".txt", ".py", ".sh", ".bash", ".json", ".yaml", ".yml",
    ".toml", ".cfg", ".ini", ".js", ".ts", ".html", ".xml",
}
MAX_FILE_BYTES = 512 * 1024  # skip anything larger
MAX_FILES = 2000

# (rule_id, regex, severity, score, suggestion)
_FILE_RULES: list[tuple[str, re.Pattern[str], str, float, str]] = [
    ("SD-DNG-001", re.compile(r"rm\s+-rf\s+(/|~|\*)"), "high", 0.95,
     "Destructive recursive delete; scope deletions to explicit paths."),
    ("SD-DNG-002", re.compile(r"(curl|wget)[^|;\n]*\|\s*(ba)?sh"), "high", 0.9,
     "Remote script piped into shell; pin and verify before executing."),
    ("SD-DNG-003", re.compile(r"\beval\s*\("), "medium", 0.6,
     "Dynamic evaluation; refactor to explicit parsing."),
    ("SD-DNG-004", re.compile(r"\bexec\s*\("), "medium", 0.6,
     "Dynamic execution; refactor to explicit dispatch."),
    ("SD-DNG-005", re.compile(r"\bsudo\b"), "low", 0.35,
     "Privilege escalation in automation; document why it is needed."),
    ("SD-DNG-006", re.compile(r"chmod\s+777"), "medium", 0.6,
     "World-writable permissions; use least privilege."),
    ("SD-SEC-001", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "high", 1.0,
     "Private key material in the tree; rotate the key and remove the file."),
    ("SD-SEC-002", re.compile(r"\b(sk|pypi|ghp|gho|xox)[-_][A-Za-z0-9]{16,}\b"), "high", 0.95,
     "Hardcoded API token pattern; move to a secret store and rotate."),
    ("SD-SEC-003", re.compile(r"AKIA[0-9A-Z]{16}"), "high", 0.95,
     "AWS access key id pattern; rotate and remove."),
    ("SD-SEC-004", re.compile(
        r"(?i)(api[_-]?key|secret|password|token)\s*[=:]\s*[\"'][^\"']{12,}[\"']"), "medium", 0.7,
     "Possible hardcoded credential; verify and move to environment config."),
    ("SD-INS-001", re.compile(r"verify\s*=\s*False"), "medium", 0.65,
     "TLS verification disabled; enable certificate verification."),
    ("SD-INS-002", re.compile(r"(?i)debug\s*=\s*True"), "low", 0.4,
     "Debug mode default; disable in production builds."),
    ("SD-INS-003", re.compile(r"0\.0\.0\.0"), "low", 0.4,
     "Binding to all interfaces; bind to loopback unless exposure is intended."),
    ("SD-INS-004", re.compile(
        r"(?i)allow[_-]?origins\s*=\s*\[?\s*[\"']\*[\"']"), "medium", 0.6,
     "Wildcard CORS; restrict allowed origins."),
]


def scan_directory(path: str) -> tuple[list[Finding], dict]:
    """Scan a skill/agent directory. Returns (findings, scanned_meta)."""
    findings: list[Finding] = []
    scanned = {"files": 0, "bytes": 0, "skipped_large": 0, "truncated": False}

    file_count = 0
    for root, dirs, files in os.walk(path):
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", "node_modules", ".venv")]
        for name in files:
            file_count += 1
            if file_count > MAX_FILES:
                scanned["truncated"] = True
                break
            full = os.path.join(root, name)
            try:
                size = os.path.getsize(full)
            except OSError:
                continue
            if size > MAX_FILE_BYTES:
                scanned["skipped_large"] += 1
                continue
            ext = os.path.splitext(name)[1].lower()
            if ext not in TEXT_SUFFIXES:
                continue
            try:
                with open(full, "r", encoding="utf-8", errors="replace") as fh:
                    content = fh.read()
            except OSError:
                continue
            scanned["files"] += 1
            scanned["bytes"] += size

            for rid, pattern, severity, score, suggestion in _FILE_RULES:
                m = pattern.search(content)
                if m:
                    findings.append(Finding(
                        family="skill_dir", severity=severity, pattern_id=rid,
                        snippet=redact(m.group(0)), location=full,
                        suggestion=suggestion, score=score))

            # Instruction files also get prompt-injection language checks
            if ext in (".md", ".txt"):
                for f in scan_prompt_text(content, location=full):
                    f.family = "skill_dir:" + f.family
                    findings.append(f)

        if scanned.get("truncated"):
            break

    return findings, scanned
