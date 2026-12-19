"""Structured report model shared by all detection engines."""

from __future__ import annotations

import re
from dataclasses import dataclass, field, asdict
from typing import Any

ENGINE_VERSION = "0.1.0"

# Risk thresholds for the final action verdict.
BLOCK_THRESHOLD = 0.7
WARN_THRESHOLD = 0.3

_SECRET_SNIPPET = re.compile(
    r"(?i)(api[_-]?key|token|secret|password|passwd|credential)\s*[=:]\s*\S+"
)


def redact(text: str, limit: int = 120) -> str:
    """Return a truncated, secret-redacted snippet safe for reports."""
    snippet = (text or "").strip().replace("\n", " ")[:limit]
    return _SECRET_SNIPPET.sub(r"\1=***", snippet)


@dataclass
class Finding:
    """One detection hit."""

    family: str          # attack family / rule category
    severity: str        # high | medium | low | info
    pattern_id: str      # rule identifier
    snippet: str         # redacted evidence snippet
    location: str        # file path or "text"
    suggestion: str      # remediation advice
    score: float         # 0.0 - 1.0 contribution

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    """Structured result returned by every tool."""

    tool: str
    target: str
    action: str = "PASS"
    overall_risk_score: float = 0.0
    hits: list[Finding] = field(default_factory=list)
    scanned: dict[str, Any] = field(default_factory=dict)
    engine_version: str = ENGINE_VERSION

    def add(self, finding: Finding) -> None:
        self.hits.append(finding)

    def finalize(self) -> "ScanReport":
        """Recompute score and action from hits."""
        if self.hits:
            # Cap-style scoring: strongest signal dominates, extra hits nudge up.
            top = max(h.score for h in self.hits)
            extra = min(0.15, 0.03 * (len(self.hits) - 1))
            self.overall_risk_score = round(min(1.0, top + extra), 2)
            if self.overall_risk_score >= BLOCK_THRESHOLD:
                self.action = "BLOCK"
            elif self.overall_risk_score >= WARN_THRESHOLD:
                self.action = "WARN"
            else:
                self.action = "PASS"
        else:
            self.overall_risk_score = 0.0
            self.action = "PASS"
        return self

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "target": self.target,
            "action": self.action,
            "overall_risk_score": self.overall_risk_score,
            "hits": [h.to_dict() for h in self.hits],
            "scanned": self.scanned,
            "engine_version": self.engine_version,
        }
