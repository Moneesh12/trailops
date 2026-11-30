# Questions / blockers

- Host port 5432 is already in use on the developer machine (something else is listening). Default host
  port for Postgres changed to **5433** (`POSTGRES_PORT` in `.env`/`.env.example`); containers still use 5432 internally.

- **RESOLVED - `npm audit --audit-level=high` failed because of newman's dependency tree (dev tooling).** newman was removed from `web/package.json` and now runs from the pinned official Docker image (`tasks.py postman`); the audit is clean at `high` and the gate was not loosened.
- Host Python for tasks is a 3.11 venv (3.14 is the machine default; moto/pydantic wheels are safest on 3.11/3.12). Containers use 3.12.
