# Architecture

## Overview

SecureCode Analytics is a three-service system:

```
┌──────────────┐     ┌─────────────────────────┐     ┌──────────────┐
│ React + Vite │     │      FastAPI (API)      │     │   ML service │
│  dashboard   │◄───►│  auth · scans · results │◄───►│  (FastAPI)   │
└──────────────┘     │  rule engine · workers  │     └──────────────┘
                     └───────────┬─────────────┘
                                 │
              ┌──────────────────┼──────────────────┐
              ▼                  ▼                  ▼
         PostgreSQL           Redis             MinIO / S3
```

## Detection pipeline

`POST /scans/code` and `POST /scans/upload` share one pipeline implemented in
[`backend/app/services/scan_engine.py`](backend/app/services/scan_engine.py):

1. **Language resolution** — file extension, then content heuristics.
2. **Rule pass** — a compiled regex catalogue
   ([`rules.py`](backend/app/services/rules.py), 40+ rules across 14 languages)
   matches line-by-line, skipping comments, and annotates each hit with CWE,
   OWASP and a fix.
3. **Parser pass** — Python snippets are `ast.parse`d; syntax errors become a
   low-severity finding instead of silently skipping rules.
4. **ML pass** — the API calls the ML service for a probability score; results
   are merged, and rule+ML agreement raises confidence. Failure is silent.
5. **Dedupe + rank** — duplicates collapse, findings sort by severity then line.

## Execution modes

| Mode | Trigger | Behaviour |
|------|---------|-----------|
| In-process | default | A daemon thread runs the scan; the API waits up to 15s then returns the result |
| Celery | `CELERY_ENABLED=true` | The API enqueues `execute_scan`; a worker runs it; progress streams over WebSocket |

The `Scan.status` state machine is `pending → running → completed | failed`.

## Data model

`User` — `APIKey` — `Project` — `Scan` — `Vulnerability` — `ScanRule`.

Scans and vulnerabilities use UUID string primary keys; `Vulnerability`
carries a denormalised `severity_rank` (0–4) for fast sorting. Raw submitted
source is stored in the scan's `metadata` JSON only during execution, then
stripped before persistence (or stored in object storage for uploads).

## Key design decisions

- **SQLite by default.** `DATABASE_URL` swaps to PostgreSQL in Compose without
  code changes; models avoid dialect-specific features.
- **Dependency-tolerant ML.** `scikit-learn` is imported lazily; the ML service
  (and the API's ML client) fall back to heuristics or rule-only results.
- **Storage abstraction.** `STORAGE_BACKEND=local|s3` selects a filesystem or
  S3 backend behind one interface, with traversal-safe keys.
- **Graceful degradation.** Rate limiting is in-process (swap for Redis at
  scale), Celery is optional, and the ML call never fails a scan.

## Testing strategy

- `backend/tests` — 39 tests: auth flows, scan detection, uploads, projects,
  ownership isolation, and engine-level rule checks. A file-backed SQLite DB
  keeps the request session and background thread on separate connections.
- `ml-service/tests` — health and predict (runs in fallback mode without a
  trained model).
