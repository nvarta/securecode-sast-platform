"""Tolerant client for the optional ML inference service."""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Tuple

import httpx

from app.core.config import settings
from app.services.findings import Finding

logger = logging.getLogger(__name__)


class MlClient:
    """Calls ``POST {ML_SERVICE_URL}/predict``; never raises into the scan path."""

    def __init__(self, base_url: str | None = None, timeout: float | None = None):
        self.base_url = (base_url or settings.ML_SERVICE_URL).rstrip("/")
        self.timeout = timeout if timeout is not None else settings.ML_TIMEOUT_SECONDS
        self._last_status: str = "unknown"

    @property
    def last_status(self) -> str:
        return self._last_status

    def available(self) -> bool:
        if not settings.ML_ENABLED:
            return False
        try:
            response = httpx.get(f"{self.base_url}/health", timeout=self.timeout)
            return response.status_code == 200
        except Exception:
            return False

    def predict(
        self, code: str, language: str, filename: str
    ) -> Tuple[List[Finding], Dict[str, Any]]:
        meta: Dict[str, Any] = {"used": False, "status": "skipped"}
        if not settings.ML_ENABLED:
            meta["status"] = "disabled"
            return [], meta

        payload = {"code": code[:200_000], "language": language, "filename": filename}
        try:
            response = httpx.post(
                f"{self.base_url}/predict",
                json=payload,
                timeout=self.timeout,
            )
            if response.status_code != 200:
                meta["status"] = f"http_{response.status_code}"
                self._last_status = meta["status"]
                return [], meta
            data = response.json()
        except Exception as exc:  # network refused, timeout, bad JSON...
            logger.debug("ML service unavailable: %s", exc)
            meta["status"] = "unavailable"
            self._last_status = meta["status"]
            return [], meta

        findings: List[Finding] = []
        for item in data.get("findings", []):
            findings.append(
                Finding(
                    rule_id=item.get("rule_id"),
                    type=item.get("type", "ML Detection"),
                    severity=item.get("severity", "medium"),
                    title=item.get("title", "Machine-learning detection"),
                    description=item.get("description", ""),
                    recommendation=item.get("recommendation", "Review the flagged code."),
                    file_path=filename,
                    line_number=int(item.get("line_number") or 1),
                    column_number=int(item.get("column_number") or 1),
                    code_snippet=(item.get("code_snippet") or "")[:400],
                    cwe_id=item.get("cwe_id"),
                    owasp_category=item.get("owasp_category"),
                    confidence=float(item.get("confidence", 0.6)),
                    detection_method="ml_model",
                )
            )

        meta.update(
            {
                "used": True,
                "status": "ok",
                "model": data.get("model", "unknown"),
                "findings": len(findings),
                "latency_ms": data.get("latency_ms"),
            }
        )
        self._last_status = "ok"
        return findings, meta
