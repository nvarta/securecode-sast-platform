# Deployment guide

## Local (zero dependencies)

SQLite + in-process workers mean the whole platform runs with just Python:

```bash
make setup && make backend
```

## Docker Compose (recommended for teams)

```bash
cp backend/.env.example backend/.env
# set SECRET_KEY to a 64-char random string
docker compose up --build
```

Compose starts PostgreSQL, Redis, MinIO, the API (which also serves the built
frontend), a Celery worker, the ML service, Prometheus and Grafana.

### Create the admin user

```bash
docker compose exec api python scripts/create_admin.py default
# username: admin / password: admin123 (change immediately)
```

## Kubernetes

1. Build and push the image.
2. Apply the secret (edit `infrastructure/k8s/secrets.example.yaml` first):
   ```bash
   kubectl apply -f infrastructure/k8s/secrets.example.yaml
   kubectl apply -f infrastructure/k8s/api.yaml
   ```
3. Add an Ingress to expose the API and attach TLS.

The API deployment ships with a `HorizontalPodAutoscaler` (CPU, min 2 / max 10)
so it scales with scan demand; point `REDIS_URL` and `CELERY_ENABLED=true` at a
Redis cluster and scale the worker deployment independently.

## Configuration reference

All settings are environment variables (see `backend/.env.example`). The
important ones:

| Variable | Default | Notes |
|----------|---------|-------|
| `DATABASE_URL` | `sqlite:///./data/sast.db` | Use PostgreSQL in production |
| `REDIS_URL` / `CELERY_ENABLED` | unset / `False` | Enable async workers |
| `STORAGE_BACKEND` | `local` | `s3` for MinIO/AWS |
| `ML_SERVICE_URL` | `http://localhost:8001` | ML scorer; safe to disable |
| `SECRET_KEY` | generated | **Set a stable value** across restarts |
| `RATE_LIMIT_REQUESTS` | `120` | Per-IP per-minute budget |

## Observability

- `GET /health` — liveness/readiness with DB/storage/ML status.
- `GET /metrics` — Prometheus metrics (basic).
- Grafana is preconfigured via Docker Compose; add the Prometheus datasource
  (target `prometheus:9090`) to graph scan throughput and error rates.
