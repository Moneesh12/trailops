# Pinned versions

Host: Python 3.11 venv (containers: Python 3.12), Node 24 (container `node:24.22.3-alpine`), Docker Compose v5.
Postgres image: `postgres:16.4-alpine`.

Python packages are pinned exactly in `requirements.txt` / `requirements-dev.txt`.
Web packages are pinned exactly in `web/package.json` (+ `package-lock.json`).

## Exact pins (see the files for the full list)
- Python (`requirements.txt` / `requirements-dev.txt`): fastapi 0.165.0, uvicorn 0.55.0, pydantic 2.14.4, pydantic-settings 2.16.3, psycopg[binary] 3.3.9, PyJWT 2.15.1,
  bcrypt 5.0.0, PyYAML 6.0.4, boto3 1.44.13, httpx 0.29.0; dev: pytest 9.2.0, pytest-cov 7.1.0, moto 5.2.6, ruff 0.17.6, pip-audit 2.10.1.
- Web (`web/package.json`): react 19.3.1, react-router-dom 7.18.7, vite 8.4.0, typescript 6.0.3, vitest 5.1.2, @playwright/test 1.65.1, eslint 10.16.0. newman 6.1.3 runs from the official Docker image `postman/newman:6.1.3-alpine` (not an npm dependency).
- Images: `postgres:16.4-alpine`, `python:3.12.16-slim` (API/consumer), `node:24.22.3-alpine` (web dev server).
- Measured host tooling (2026-11-29): Python 3.11.9 venv, Node 24.14.0, npm 11.9.0, Docker 29.9.3, Compose v5.7.1, git 2.53.0.
- GitHub Actions use major-version tags (`actions/checkout@v4`, `setup-python@v5`, `setup-node@v4`, `upload-artifact@v4`, `gitleaks/gitleaks-action@v2`); pin to commit SHAs when hardening.
