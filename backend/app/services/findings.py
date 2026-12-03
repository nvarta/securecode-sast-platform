"""
Pure data structures shared by the scan engine, ML client and API.

Keeping ``Finding``/``ScanReport`` here breaks the scan-engine <-> ml-client
import cycle and lets both sides import without side effects.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, List

from app.services.rules import EXTENSION_LANGUAGE, SEVERITY_RANK, SEVERITY_ORDER


@dataclass
class Finding:
    rule_id: str | None
    type: str
    severity: str
    title: str
    description: str
    recommendation: str
    file_path: str
    line_number: int
    column_number: int
    code_snippet: str
    cwe_id: str | None = None
    owasp_category: str | None = None
    confidence: float = 0.8
    detection_method: str = "rule_based"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "type": self.type,
            "severity": self.severity,
            "title": self.title,
            "description": self.description,
            "recommendation": self.recommendation,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "column_number": self.column_number,
            "code_snippet": self.code_snippet,
            "cwe_id": self.cwe_id,
            "owasp_category": self.owasp_category,
            "confidence": round(self.confidence, 2),
            "detection_method": self.detection_method,
        }


@dataclass
class ScanReport:
    language: str
    filename: str
    lines_scanned: int
    duration_ms: float
    findings: List[Finding] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def severity_summary(self) -> Dict[str, int]:
        summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for finding in self.findings:
            summary[finding.severity] = summary.get(finding.severity, 0) + 1
        return summary


def detect_language(filename: str | None, code: str = "") -> str:
    if filename:
        lower = filename.lower()
        for ext, language in EXTENSION_LANGUAGE.items():
            if lower.endswith(ext):
                return language
    snippet = code[:4000]
    if re.search(r"^\s*(?:def |import |from \w+ import )", snippet, re.M):
        return "python"
    if re.search(r"\b(?:const|let|function|=>|require\()", snippet):
        return "javascript"
    if re.search(r"\bpublic\s+class\b|System\.out\.println", snippet):
        return "java"
    if re.search(r"#include\s*<", snippet):
        return "cpp"
    if re.search(r"^\s*package\s+main\b|\bfunc\s+\w+\(", snippet, re.M):
        return "go"
    return "python"


def severity_rank(severity: str) -> int:
    return SEVERITY_RANK.get(severity, 0)


def severity_order(severity: str) -> int:
    return SEVERITY_ORDER.get(severity, 9)
