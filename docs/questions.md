# Questions / blockers

- Host port 5432 is already in use on the developer machine (something else is listening). Default host
  port for Postgres changed to **5433** (`POSTGRES_PORT` in `.env`/`.env.example`); containers still use 5432 internally.

- **OPEN - `npm audit --audit-level=high` currently FAILS (1 advisory chain, dev tooling only).**
  `newman@6.2.3` -> `postman-collection` -> `@faker-js/faker@5.5.3` (GHSA-qxc2-j82w-r537, `helpers.fake` code execution).
  The shipped/runtime dependency set is clean (`npm audit --omit=dev` = 0). I fixed the other newman-related advisories
  (lodash, underscore, handlebars incl. a critical, flatted, node-forge, uuid) with exact `overrides` in `web/package.json`; newman still passes 36/36.
  The faker advisory has no non-breaking fix: faker >= 10.5 breaks newman (`reading 'city'`, tried and reverted) and `npm audit fix --force` downgrades newman to 4.6.1.
  I did NOT relax the audit gate (CLAUDE.md: never weaken checks), so `tasks.py scan` and the CI `npm audit` step stay at `high` and will be red until you decide:
  (a) accept the dev-only risk and scope the gate to `--omit=dev` (+ `critical` for all), (b) replace newman as the collection runner, or (c) pin a newman release that fixes it when one exists.
- Host Python for tasks is a 3.11 venv (3.14 is the machine default; moto/pydantic wheels are safest on 3.11/3.12). Containers use 3.12.
