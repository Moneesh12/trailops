"""Shared request helpers: DB access and the authenticated user."""

from __future__ import annotations

from dataclasses import dataclass

import jwt
import psycopg
from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.api.errors import ApiError
from app.api.security import decode_token
from app.db.conn import connect

bearer = HTTPBearer(auto_error=False)


@dataclass(frozen=True)
class CurrentUser:
    id: int
    username: str
    role: str


def db(request: Request) -> psycopg.Connection:
    """Open a connection (use ``with db(request) as conn``: commits on success, rolls back on error)."""
    return connect(request.app.state.dsn)


def current_user(
    request: Request, creds: HTTPAuthorizationCredentials | None = Depends(bearer)
) -> CurrentUser:
    """Resolve the bearer token to a user that still exists in the database."""
    if creds is None:
        raise ApiError(401, "unauthorized", "missing bearer token", {"WWW-Authenticate": "Bearer"})
    try:
        claims = decode_token(request.app.state.settings.jwt_secret, creds.credentials)
    except jwt.PyJWTError:
        raise ApiError(
            401, "unauthorized", "invalid or expired token", {"WWW-Authenticate": "Bearer"}
        ) from None
    with db(request) as conn:
        row = conn.execute(
            "SELECT id, username, role FROM users WHERE username = %s", (claims["sub"],)
        ).fetchone()
    if row is None:
        raise ApiError(401, "unauthorized", "unknown user", {"WWW-Authenticate": "Bearer"})
    return CurrentUser(id=row["id"], username=row["username"], role=row["role"])


def paging(page: int, page_size: int) -> tuple[int, int]:
    """(limit, offset) for 1-based pages."""
    return page_size, (page - 1) * page_size
