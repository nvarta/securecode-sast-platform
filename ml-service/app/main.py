"""
SecureCode ML service - lightweight hybrid scoring.

The rule engine in the API is the primary detector; this service augments it
with a model that scores the *probability a snippet contains a vulnerability
class*. It is intentionally dependency-light: a scikit-learn
``TfidfVectorizer`` + ``LogisticRegression`` trained on a small seed corpus
shipped in this repository. When the model artifact or scikit-learn is absent
the service still answers ``/health`` and ``/predict`` with graceful
fallbacks so the API degrades cleanly.
"""

from __future__ import annotations

import logging
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import FastAPI
from fastapi.middleware.gzip import GZipMiddleware
from pydantic import BaseModel, Field

from app.classifier import VulnerabilityClassifier

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")

app = FastAPI(title="SecureCode ML Service", version="1.0.0", docs_url="/docs", openapi_url="/openapi.json")
app.add_middleware(GZipMiddleware, minimum_size=512)

MODEL_PATH = Path(__file__).resolve().parents[1] / "models" / "classifier.joblib"
_classifier: Optional[VulnerabilityClassifier] = None
_load_attempted = False


def _get_classifier() -> Optional[VulnerabilityClassifier]:
    global _classifier, _load_attempted
    if not _load_attempted:
        _load_attempted = True
        try:
            _classifier = VulnerabilityClassifier.load(MODEL_PATH)
            logger.info("Loaded model from %s", MODEL_PATH)
        except Exception as exc:  # pragma: no cover - depends on optional sklearn/model
            logger.warning("Model unavailable (%s); running in heuristic mode", exc)
            _classifier = None
    return _classifier


class PredictRequest(BaseModel):
    code: str = Field(min_length=1, max_length=200_000)
    language: str = "python"
    filename: Optional[str] = None


class Finding(BaseModel):
    rule_id: Optional[str] = None
    type: str
    severity: str
    title: str
    description: str
    recommendation: str
    line_number: int
    column_number: int = 1
    code_snippet: str = ""
    cwe_id: Optional[str] = None
    owasp_category: Optional[str] = None
    confidence: float


class PredictResponse(BaseModel):
    findings: List[Finding]
    model: str
    confidence_threshold: float
    latency_ms: float


@app.get("/health")
def health() -> Dict[str, Any]:
    model = _get_classifier()
    return {
        "status": "healthy",
        "service": "securecode-ml",
        "version": "1.0.0",
        "model": model.name if model else "heuristic-fallback",
        "model_loaded": model is not None,
    }


@app.get("/")
def root() -> Dict[str, str]:
    return {"message": "SecureCode ML service", "docs": "/docs", "health": "/health"}


@app.post("/predict", response_model=PredictResponse)
def predict(payload: PredictRequest) -> PredictResponse:
    started = time.perf_counter()
    classifier = _get_classifier()

    if classifier is not None:
        findings = classifier.predict(payload.code, payload.language)
        model_name = classifier.name
    else:
        # Deterministic fallback so the API's merged results stay meaningful
        # without torch/transformers available at deploy time.
        findings = heuristic_findings(payload.code, payload.language)
        model_name = "heuristic-fallback"

    latency_ms = round((time.perf_counter() - started) * 1000, 2)
    return PredictResponse(
        findings=[Finding(**item) for item in findings],
        model=model_name,
        confidence_threshold=classifier.confidence_threshold if classifier else 0.55,
        latency_ms=latency_ms,
    )


def heuristic_findings(code: str, language: str) -> List[Dict[str, Any]]:
    """Lightweight regex pass used when the trained model is unavailable.

    This intentionally mirrors a tiny subset of the API rule engine; the API
    deduplicates overlapping hits, so returns stay clean.
    """
    import re

    patterns = {
        "python": [
            ("ML-PY-EVAL", "Remote Code Execution", "critical", r"\beval\s*\(", 0.9),
            ("ML-PY-PICKLE", "Insecure Deserialization", "critical", r"\bpickle\.loads?\s*\(", 0.9),
            ("ML-PY-SHELL", "Command Injection", "critical", r"\bos\.system\s*\(", 0.85),
            ("ML-PY-SECRET", "Hardcoded Secret", "high", r"(?i)(?:password|secret|api_key|token)\s*=\s*[\"'][^\"']{6,}[\"']", 0.8),
        ],
        "javascript": [
            ("ML-JS-EVAL", "Remote Code Execution", "critical", r"\beval\s*\(", 0.9),
            ("ML-JS-XSS", "Cross-Site Scripting", "high", r"\.innerHTML\s*=", 0.8),
        ],
        "typescript": [
            ("ML-JS-EVAL", "Remote Code Execution", "critical", r"\beval\s*\(", 0.9),
            ("ML-JS-XSS", "Cross-Site Scripting", "high", r"\.innerHTML\s*=", 0.8),
        ],
        "java": [
            ("ML-JAVA-SQL", "SQL Injection", "critical", r"createStatement\s*\(|prepareStatement\s*\(", 0.75),
            ("ML-JAVA-EXEC", "Command Injection", "critical", r"Runtime\.getRuntime\(\)\.exec\(", 0.85),
        ],
        "go": [
            ("ML-GO-EXEC", "Command Injection", "critical", r"exec\.Command\(", 0.7),
        ],
    }

    findings: List[Dict[str, Any]] = []
    for rule_id, vtype, severity, pattern, confidence in patterns.get(language, []):
        for line_no, line in enumerate(code.splitlines(), start=1):
            match = re.search(pattern, line)
            if match:
                findings.append(
                    {
                        "rule_id": rule_id,
                        "type": vtype,
                        "severity": severity,
                        "title": f"{vtype} (ML)",
                        "description": "Pattern scored by the ML service fallback model.",
                        "recommendation": "Review the flagged line and apply the matching rule-engine guidance.",
                        "line_number": line_no,
                        "column_number": match.start() + 1,
                        "code_snippet": line.strip()[:400],
                        "cwe_id": None,
                        "owasp_category": None,
                        "confidence": confidence,
                    }
                )
    return findings


if __name__ == "__main__":  # pragma: no cover
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=8001, reload=True)
