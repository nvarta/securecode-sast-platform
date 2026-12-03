# API reference

Base URL: `http://localhost:8000/api/v1`. Interactive docs: `/api/docs`.

All endpoints except registration/login/refresh/rules require
`Authorization: Bearer <access_token>`.

## Authentication

```bash
# Register (the first account becomes admin)
curl -sX POST localhost:8000/api/v1/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","email":"admin@example.com","password":"Str0ng!Pass","full_name":"Admin"}'

# Login
curl -sX POST localhost:8000/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"Str0ng!Pass"}'
```

## Scanning

```bash
TOKEN=... # from login response

# Paste code
curl -sX POST localhost:8000/api/v1/scans/code \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"language":"python","code":"import os\nos.system(\"rm -rf \" + path)"}'

# Upload a file
curl -sX POST localhost:8000/api/v1/scans/upload \
  -H "Authorization: Bearer $TOKEN" -F 'file=@app.py' -F 'language=python'

# History + statistics
curl -s localhost:8000/api/v1/scans -H "Authorization: Bearer $TOKEN"
curl -s localhost:8000/api/v1/scans/stats -H "Authorization: Bearer $TOKEN"

# Single result + severity filter
curl -s localhost:8000/api/v1/scans/<scan_id> -H "Authorization: Bearer $TOKEN"
curl -s localhost:8000/api/v1/scans/<scan_id>/vulnerabilities?severity=critical \
  -H "Authorization: Bearer $TOKEN"
```

## WebSocket

Connect to `ws://localhost:8000/ws/scans?token=<access_token>`. Events:
`connected`, `scan.started`, `scan.completed`, `scan.failed`.

## Errors

Errors return a consistent JSON envelope:

```json
{ "error": "AUTH_ERROR", "message": "...", "type": "authentication_error" }
```

Common codes: `AUTH_ERROR` (401), `AUTHZ_ERROR` (403), `NOT_FOUND` (404),
`CONFLICT` (409), `VALIDATION_ERROR` (422), `RATE_LIMITED` (429),
`SCAN_ERROR` (422), `INTERNAL_ERROR` (500).
