# Questions / blockers

- Host port 5432 is already in use on the developer machine (something else is listening). Default host
  port for Postgres changed to **5433** (`POSTGRES_PORT` in `.env`/`.env.example`); containers still use 5432 internally.
