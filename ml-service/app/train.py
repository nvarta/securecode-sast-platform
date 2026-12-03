#!/usr/bin/env python3
"""Train the bundled vulnerability classifier and save it to ``models/``.

    python -m app.train            # default corpus
    python -m app.train --extra extra.jsonl --out models/classifier.joblib
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from app.classifier import VulnerabilityClassifier  # noqa: E402


def load_extra(path: Path) -> List[Tuple[str, str]]:
    rows: List[Tuple[str, str]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        row = json.loads(line)
        rows.append((row["label"], row["code"]))
    return rows


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--extra", type=Path, help="JSONL file with {label, code} rows")
    parser.add_argument("--out", type=Path, default=Path("models/classifier.joblib"))
    args = parser.parse_args()

    extra = load_extra(args.extra) if args.extra else None
    classifier = VulnerabilityClassifier.train(extra=extra)
    classifier.save(args.out)
    print(f"Trained model saved to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
