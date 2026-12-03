"""
Trainable, dependency-tolerant vulnerability classifier.

Design
------
A ``TfidfVectorizer`` (character n-grams) fed into a ``LogisticRegression``
multiclass classifier predicts the most likely vulnerability *class* for a
snippet (or "benign"). ``scikit-learn`` is imported lazily, so the service can
start and answer requests even when the model has never been trained or the
library is not installed.
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

CLASSES = [
    "sql_injection",
    "command_injection",
    "remote_code_execution",
    "insecure_deserialization",
    "hardcoded_secret",
    "xss",
    "benign",
]

# A tiny but representative seed corpus. Extend this file to grow the model;
# ``train.py`` can ingest additional JSONL examples too.
SEED: List[Tuple[str, str]] = [
    ("sql_injection", 'cursor.execute("SELECT * FROM users WHERE id = \'" + user_id + "\'")'),
    ("sql_injection", 'db.query(f"SELECT * FROM t WHERE id = {cid}")'),
    ("sql_injection", 'conn.execute("SELECT * FROM u WHERE name = \'%s\'" % name)'),
    ("command_injection", "os.system('rm -rf ' + path)"),
    ("command_injection", 'subprocess.call("ls " + user_input, shell=True)'),
    ("command_injection", 'exec("curl " + url)'),
    ("remote_code_execution", "eval(request.args['x'])"),
    ("remote_code_execution", "eval(userInput)"),
    ("remote_code_execution", "exec(compile(payload, '<string>', 'exec'))"),
    ("insecure_deserialization", "pickle.loads(blob)"),
    ("insecure_deserialization", "yaml.load(data)"),
    ("insecure_deserialization", "Marshal.load(raw)"),
    ("hardcoded_secret", 'password = "S3cr3t!value"'),
    ("hardcoded_secret", 'API_KEY = "sk_live_example"'),
    ("hardcoded_secret", 'const secret = "abc123456789"'),
    ("xss", 'el.innerHTML = "<b>" + userInput'),
    ("xss", "document.write(name)"),
    ("benign", "def add(a, b):\n    return a + b"),
    ("benign", "const sum = (a, b) => a + b"),
    ("benign", "SELECT id FROM users WHERE active = TRUE"),
    ("benign", "fmt.Println(\"hello world\")"),
]


class VulnerabilityClassifier:
    def __init__(self, vectorizer: Any, model: Any):
        self._vectorizer = vectorizer
        self._model = model
        self.name = "tfidf-logreg"
        self.confidence_threshold = 0.55

    @classmethod
    def train(cls, extra: Optional[List[Tuple[str, str]]] = None, save_path: Optional[Path] = None) -> "VulnerabilityClassifier":
        from sklearn.feature_extraction.text import TfidfVectorizer
        from sklearn.linear_model import LogisticRegression

        corpus = list(SEED) + (extra or [])
        texts = [text for _, text in corpus]
        labels = [label for label, _ in corpus]

        vectorizer = TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 4), min_df=1, max_features=30_000)
        X = vectorizer.fit_transform(texts)
        model = LogisticRegression(max_iter=1000, C=1.0, class_weight="balanced")
        model.fit(X, labels)

        classifier = cls(vectorizer, model)
        if save_path:
            classifier.save(save_path)
        return classifier

    def predict_proba(self, code: str) -> Dict[str, float]:
        from sklearn.exceptions import NotFittedError  # noqa: F401

        X = self._vectorizer.transform([code])
        proba = self._model.predict_proba(X)[0]
        return {label: float(score) for label, score in zip(self._model.classes_, proba)}

    def predict(self, code: str, language: str) -> List[Dict[str, Any]]:
        """Return findings only when a vulnerability class clears the threshold."""
        try:
            distribution = self.predict_proba(code)
        except Exception as exc:  # pragma: no cover - sklearn fault
            logger.warning("Inference failed: %s", exc)
            return []

        findings: List[Dict[str, Any]] = []
        for label, score in sorted(distribution.items(), key=lambda kv: kv[1], reverse=True):
            if label == "benign":
                break
            if score < self.confidence_threshold:
                continue
            findings.append(
                {
                    "rule_id": f"ML-{label.upper()}",
                    "type": _humanise(label),
                    "severity": _severity(label),
                    "title": f"Likely {_humanise(label)} (model confidence {score:.0%})",
                    "description": "Classified by the ML service as exhibiting this vulnerability pattern.",
                    "recommendation": "Review the snippet and confirm with the rule-engine guidance.",
                    "line_number": 1,
                    "column_number": 1,
                    "code_snippet": code[:400].splitlines()[0] if code else "",
                    "cwe_id": _cwe(label),
                    "owasp_category": _owasp(label),
                    "confidence": round(score, 3),
                }
            )
        return findings

    def save(self, path: Path) -> None:
        import joblib

        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump({"vectorizer": self._vectorizer, "model": self._model}, path)

    @classmethod
    def load(cls, path: Path) -> "VulnerabilityClassifier":
        import joblib

        artifact = joblib.load(path)
        return cls(artifact["vectorizer"], artifact["model"])


def _humanise(label: str) -> str:
    return label.replace("_", " ").title()


def _severity(label: str) -> str:
    return {
        "sql_injection": "critical",
        "command_injection": "critical",
        "remote_code_execution": "critical",
        "insecure_deserialization": "critical",
        "hardcoded_secret": "high",
        "xss": "high",
    }.get(label, "medium")


def _cwe(label: str) -> Optional[str]:
    return {
        "sql_injection": "CWE-89",
        "command_injection": "CWE-78",
        "remote_code_execution": "CWE-95",
        "insecure_deserialization": "CWE-502",
        "hardcoded_secret": "CWE-798",
        "xss": "CWE-79",
    }.get(label)


def _owasp(label: str) -> Optional[str]:
    return {
        "sql_injection": "A03:2021 - Injection",
        "command_injection": "A03:2021 - Injection",
        "remote_code_execution": "A03:2021 - Injection",
        "insecure_deserialization": "A08:2021 - Software and Data Integrity Failures",
        "hardcoded_secret": "A07:2021 - Identification and Authentication Failures",
        "xss": "A03:2021 - Injection",
    }.get(label)
