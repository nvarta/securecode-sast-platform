# SecureCode Analytics Platform — development automation.
# Requires: python 3.11+, node 18+ (optional docker).
.PHONY: help setup backend test ml frontend build docker clean

PY ?= python3
VENV ?= .venv
PIP := $(VENV)/Scripts/python -m pip
PYTHON := $(VENV)/Scripts/python

help:
	@echo "SecureCode Analytics Platform"
	@echo "============================="
	@echo "  make setup      - create venv + install backend & ML deps"
	@echo "  make backend    - run the API on :8000"
	@echo "  make ml         - run the ML service on :8001"
	@echo "  make frontend   - run the dashboard dev server on :5173"
	@echo "  make test       - run backend + ML test suites"
	@echo "  make build      - build the frontend production bundle"
	@echo "  make admin      - create an admin user"
	@echo "  make seed       - seed demo data"
	@echo "  make docker     - build & run the full stack with Docker Compose"
	@echo "  make clean      - remove venv, build output and caches"

setup:
	$(PY) -m venv $(VENV)
	$(PIP) install --upgrade pip
	$(PIP) install -r backend/requirements.txt
	$(PIP) install -r ml-service/requirements.txt
	cd frontend && npm install --no-audit --no-fund
	@echo "Setup complete. Copy backend/.env.example to backend/.env to configure."

backend:
	cd backend && ../$(VENV)/Scripts/python -m uvicorn app.main:app --reload --port 8000

ml:
	cd ml-service && ../$(VENV)/Scripts/python -m uvicorn app.main:app --reload --port 8001

frontend:
	cd frontend && npm run dev

test:
	cd backend && ../$(VENV)/Scripts/python -m pytest
	cd ml-service && ../$(VENV)/Scripts/python -m pytest

build:
	cd frontend && npm run build
	@echo "Frontend bundle written to frontend/dist (served by the API when present)."

admin:
	cd backend && ../$(VENV)/Scripts/python scripts/create_admin.py create

seed:
	cd backend && ../$(VENV)/Scripts/python scripts/seed_demo.py

docker:
	docker compose up --build

clean:
	rm -rf $(VENV) frontend/dist frontend/node_modules backend/.pytest_cache backend/.tmp
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
