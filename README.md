# SecureCode Analytics Platform

> **Open-source Static Application Security Testing (SAST)** — hybrid rule + ML
> detection across 14 languages, async scanning, and a real-time dashboard.

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688.svg)](https://fastapi.tiangolo.com)
[![React](https://img.shields.io/badge/React-61dafb.svg)](https://reactjs.org)

---

## What's in this repository

| Path | What it is |
|------|------------|
| [`backend/`](backend/) | FastAPI service: auth, projects, scans, the hybrid detection engine, and 39 passing tests |
| [`ml-service/`](ml-service/) | Optional ML scoring service (scikit-learn, with a dependency-free fallback) |
| [`frontend/`](frontend/) | React 18 + Vite dashboard (login, scan, results) |
| [`landing/index.html`](landing/index.html) | Self-contained marketing landing page (opens offline in any browser) |
| [`infrastructure/`](infrastructure/) | Docker, Kubernetes and Prometheus configuration |
| [`.github/workflows/ci.yml`](.github/workflows/ci.yml) | CI for backend, frontend and ML service |

## Quick start (no Docker)

```bash
make setup      # create venv + install backend/ML/frontend deps
make seed       # (optional) seed demo data + demo user
make backend    # API on http://localhost:8000  (docs at /api/docs)
make ml         # ML service on http://localhost:8001 (optional)
make frontend   # dashboard on http://localhost:5173
```

The backend defaults to **SQLite and in-process scanning**, so it boots with
zero external services. For PostgreSQL/Redis/MinIO/Celery, use Docker Compose.

## Quick start (Docker)

```bash
cp backend/.env.example backend/.env   # then set SECRET_KEY
docker compose up --build
```

- Landing page + API: **http://localhost:8000**
- API docs: **http://localhost:8000/api/docs**
- ML service: **http://localhost:8001/health**
- Prometheus: **http://localhost:9090** · Grafana: **http://localhost:3001**

## Key features

- **14+ languages** — Python, JavaScript/TypeScript, Java, C/C++, C#, Go, Ruby,
  PHP, Swift, Kotlin, Scala, VB.NET
- **Hybrid detection** — a precise rule engine plus an optional ML scorer that
  degrades gracefully when no model is available
- **Severity + remediation** — every finding carries line number, CWE, OWASP
  category, confidence, and a concrete fix
- **Auth & RBAC** — JWT, password hashing, admin/developer/viewer roles, API keys
- **Async scanning** — background workers (thread or Celery) with WebSocket events
- **Cloud-native** — Docker, Kubernetes HPA, Prometheus/Grafana, GitHub Actions

## API overview

| Method | Path | Description |
|--------|------|-------------|
| POST | `/api/v1/auth/register` | Create account (first user becomes admin) |
| POST | `/api/v1/auth/login` · `/token` | Obtain a JWT |
| POST | `/api/v1/scans/code` | Scan a pasted snippet |
| POST | `/api/v1/scans/upload` | Scan an uploaded file |
| GET | `/api/v1/scans` | Scan history (paginated) |
| GET | `/api/v1/scans/{id}` | Full result + vulnerabilities |
| GET | `/api/v1/scans/stats` | Rollup statistics |
| GET | `/api/v1/scans/rules` | The rule catalogue |
| POST | `/api/v1/projects` | Create a project |
| WS | `/ws/scans?token=…` | Real-time scan events |

Interactive docs live at `/api/docs` (OpenAPI) and `/api/redoc`.

## Testing

```bash
make test   # backend (39 tests) + ML service
```

## Documentation

- [`docs/api.md`](docs/api.md) — API reference and examples
- [`docs/deployment.md`](docs/deployment.md) — production deployment guide
- [`docs/architecture.md`](docs/architecture.md) — design decisions

## License

MIT — see [LICENSE](LICENSE).

**Securing code, one scan at a time.**
