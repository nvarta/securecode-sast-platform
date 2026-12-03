"""
Hybrid vulnerability detection engine.

Pipeline
--------
1. Normalise the language (extension sniffing when the caller does not say).
2. Run the compiled rule catalogue line-by-line, suppressing matches inside
   comments (best effort per language).
3. Optional AST enrichment for Python: ``ast.parse`` failures are reported as a
   syntax notice instead of being swallowed.
4. Optional ML pass: if the ML service is reachable, ask it to score the snippet
   and merge its findings with the rule results.
5. Deduplicate, rank and explain.
"""

from __future__ import annotations

import ast
import logging
import re
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from app.core.config import settings
from app.services.findings import Finding, ScanReport, detect_language, severity_order
from app.services.ml_client import MlClient
from app.services.rules import RULES

logger = logging.getLogger(__name__)

# Re-export for backwards compatibility with older imports.
__all__ = ["Finding", "ScanReport", "detect_language", "RuleEngine", "ScanEngine", "severity_rank"]


COMMENT_PREFIXES = {
    "python": ("#",),
    "javascript": ("//", "/*", "*"),
    "typescript": ("//", "/*", "*"),
    "java": ("//", "/*", "*"),
    "cpp": ("//", "/*", "*"),
    "c": ("//", "/*", "*"),
    "csharp": ("//", "/*", "*"),
    "go": ("//", "/*", "*"),
    "ruby": ("#",),
    "php": ("//", "#", "*"),
    "swift": ("//", "/*", "*"),
    "kotlin": ("//", "/*", "*"),
    "scala": ("//", "/*", "*"),
    "vb": ("'",),
}

# Rules that must still fire on comment lines (task markers are comments).
COMMENT_OK_RULES = {"PY012", "JS008"}


def severity_rank(severity: str) -> int:
    from app.services.findings import severity_rank as _rank

    return _rank(severity)


class RuleEngine:
    """Compiled rule catalogue with per-language comment awareness."""

    def __init__(self, rules: Optional[Dict[str, List[Dict[str, Any]]]] = None):
        source = rules or RULES
        self._compiled: Dict[str, List[Tuple[Dict[str, Any], re.Pattern[str]]]] = {}
        for language, rule_list in source.items():
            compiled = []
            for rule in rule_list:
                try:
                    compiled.append((rule, re.compile(rule["pattern"])))
                except re.error as exc:  # pragma: no cover - rule authoring bug
                    logger.error("Invalid regex for rule %s: %s", rule.get("id"), exc)
            self._compiled[language] = compiled

    def languages(self) -> List[str]:
        return sorted(self._compiled)

    def rule_count(self) -> int:
        return sum(len(items) for items in self._compiled.values())

    def scan(self, code: str, language: str, filename: str = "snippet") -> List[Finding]:
        findings: List[Finding] = []
        seen: set[Tuple[str, int, str]] = set()
        lines = code.splitlines()
        comments = COMMENT_PREFIXES.get(language, ())

        for rule, pattern in self._compiled.get(language, []):
            for line_number, raw_line in enumerate(lines, start=1):
                line = raw_line.rstrip()
                if not line:
                    continue
                stripped = line.lstrip()
                is_comment = any(stripped.startswith(prefix) for prefix in comments)
                if is_comment and rule["id"] not in COMMENT_OK_RULES:
                    continue

                for match in pattern.finditer(line):
                    key = (rule["id"], line_number, line.strip())
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(
                        Finding(
                            rule_id=rule["id"],
                            type=rule["type"],
                            severity=rule["severity"],
                            title=rule["title"],
                            description=rule["description"],
                            recommendation=rule["recommendation"],
                            file_path=filename,
                            line_number=line_number,
                            column_number=match.start() + 1,
                            code_snippet=line.strip()[:400],
                            cwe_id=rule.get("cwe_id"),
                            owasp_category=rule.get("owasp_category"),
                            confidence=float(rule.get("confidence", 0.8)),
                            detection_method="rule_based",
                        )
                    )
        return findings


def _python_syntax_finding(code: str, filename: str) -> Optional[Finding]:
    try:
        ast.parse(code)
        return None
    except SyntaxError as exc:
        return Finding(
            rule_id="PY000",
            type="Parse Error",
            severity="low",
            title="Python source could not be parsed",
            description=f"ast.parse failed at line {exc.lineno}: {exc.msg}. Some rules may be skipped.",
            recommendation="Confirm the submitted file is valid Python; partial results are still returned.",
            file_path=filename,
            line_number=exc.lineno or 1,
            column_number=exc.offset or 1,
            code_snippet=(exc.text or "").strip()[:400],
            cwe_id=None,
            owasp_category="Code Quality",
            confidence=1.0,
            detection_method="parser",
        )


class ScanEngine:
    """Facade used by the API, Celery tasks and scripts."""

    def __init__(self, engine: Optional[RuleEngine] = None, ml_client: Optional[MlClient] = None):
        self.rules = engine or RuleEngine()
        self.ml = ml_client if ml_client is not None else MlClient()

    def scan(
        self,
        code: str,
        language: Optional[str] = None,
        filename: Optional[str] = None,
        *,
        use_ml: bool = True,
        include_syntax: bool = True,
    ) -> ScanReport:
        started = time.perf_counter()
        resolved_language = (language or detect_language(filename, code)).lower()
        resolved_filename = filename or f"snippet.{resolved_language}"

        findings: List[Finding] = []
        metadata: Dict[str, Any] = {
            "engine": "hybrid",
            "rules_matched": 0,
            "ml_used": False,
        }

        try:
            rule_findings = self.rules.scan(code, resolved_language, resolved_filename)
        except Exception as exc:  # pragma: no cover - defensive
            logger.exception("Rule engine failed: %s", exc)
            rule_findings = []

        findings.extend(rule_findings)
        metadata["rules_matched"] = len(rule_findings)

        if include_syntax and resolved_language == "python":
            syntax = _python_syntax_finding(code, resolved_filename)
            if syntax:
                findings.append(syntax)

        if use_ml and settings.ML_ENABLED and resolved_language in {"python", "javascript", "typescript", "java", "go"}:
            ml_findings, ml_meta = self.ml.predict(code, resolved_language, resolved_filename)
            metadata["ml_used"] = ml_meta.get("used", False)
            metadata["ml_service"] = ml_meta
            findings.extend(ml_findings)

        deduped = self._dedupe(findings)
        deduped.sort(key=lambda f: (severity_order(f.severity), f.line_number, f.type))

        duration_ms = round((time.perf_counter() - started) * 1000, 2)
        return ScanReport(
            language=resolved_language,
            filename=resolved_filename,
            lines_scanned=len(code.splitlines()) or 1,
            duration_ms=duration_ms,
            findings=deduped,
            metadata=metadata,
        )

    @staticmethod
    def _dedupe(findings: Iterable[Finding]) -> List[Finding]:
        """Collapse duplicates, keeping the most confident occurrence."""
        bucket: Dict[Tuple[str, int, str], Finding] = {}
        for finding in findings:
            key = (finding.type, finding.line_number, finding.code_snippet)
            current = bucket.get(key)
            if current is None or finding.confidence > current.confidence:
                bucket[key] = finding
            elif current.detection_method == "rule_based" and finding.detection_method.startswith("ml"):
                # cross-engine agreement raises confidence
                current.confidence = min(0.99, current.confidence + 0.1)
                current.detection_method = "rule+ml"
        return list(bucket.values())
