"""POST /auth/login and GET /auth/me."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request

from app.api.deps import CurrentUser, current_user, db
from app.api.errors import ApiError
from app.api.schemas import LoginBody
from app.api.security import create_token, verify_password
from app.db.audit import append_audit

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login")
def login(body: LoginBody, request: Request) -> dict:
    """Exchange username/password for a 30-minute JWT. Successes and failures are audited."""
    client = request.client.host if request.client else "unknown"
    key = f"{client}|{body.username.lower()}"
    limiter = request.app.state.limiter
    if limiter.blocked(key):
        raise ApiError(429, "rate_limited", "too many failed logins, try again later", {"Retry-After": "60"})
    with db(request) as conn:
        user = conn.execute(
            "SELECT id, username, role, password_hash FROM users WHERE username = %s", (body.username,)
        ).fetchone()
        ok = verify_password(body.password, user["password_hash"] if user else None)
        if ok and user:
            append_audit(conn, user["username"], "login.success", f"user:{user['id']}", None, None, "login")
        else:
            append_audit(
                conn, body.username, "login.failure", "user:unknown" if not user else f"user:{user['id']}",
                None, {"client": client}, "invalid credentials",
            )  # fmt: skip
    if not (ok and user):
        limiter.record_failure(key)
        raise ApiError(401, "invalid_credentials", "invalid username or password")
    limiter.reset(key)
    token = create_token(request.app.state.settings.jwt_secret, user["username"], user["role"])
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in": 1800,
        "user": {"username": user["username"], "role": user["role"]},
    }


@router.get("/me")
def me(user: CurrentUser = Depends(current_user)) -> dict:
    return {"username": user.username, "role": user.role}
