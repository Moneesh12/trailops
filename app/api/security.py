"""JWT, password checks, login rate limiting and security headers."""

from __future__ import annotations

import threading
import time
from collections import defaultdict, deque
from collections.abc import Callable
from datetime import UTC, datetime, timedelta

import bcrypt
import jwt
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import Response

JWT_ALGORITHM = "HS256"
JWT_TTL = timedelta(minutes=30)
# Hash of a random value, used so unknown usernames cost the same bcrypt time as known ones.
_DUMMY_HASH = bcrypt.hashpw(b"not-a-real-password", bcrypt.gensalt()).decode("ascii")


def create_token(secret: str, username: str, role: str, now: datetime | None = None) -> str:
    """Issue a 30-minute JWT with claims sub and role."""
    issued = now or datetime.now(UTC)
    claims = {"sub": username, "role": role, "iat": issued, "exp": issued + JWT_TTL}
    return jwt.encode(claims, secret, algorithm=JWT_ALGORITHM)


def decode_token(secret: str, token: str) -> dict:
    """Decode and verify a JWT. Raises jwt.PyJWTError on any problem."""
    return jwt.decode(token, secret, algorithms=[JWT_ALGORITHM], options={"require": ["exp", "sub", "role"]})


def verify_password(password: str, password_hash: str | None) -> bool:
    """Constant-ish-time password check (runs bcrypt even when the user is unknown)."""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), (password_hash or _DUMMY_HASH).encode("ascii")) and (
            password_hash is not None
        )
    except ValueError:
        return False


class LoginRateLimiter:
    """In-memory sliding window limiter for failed logins, keyed by client + username."""

    def __init__(
        self, max_failures: int = 5, window_seconds: float = 60.0, clock: Callable[[], float] = time.monotonic
    ):
        self.max_failures = max_failures
        self.window = window_seconds
        self.clock = clock
        self._failures: dict[str, deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def _prune(self, key: str) -> deque[float]:
        q = self._failures[key]
        cutoff = self.clock() - self.window
        while q and q[0] <= cutoff:
            q.popleft()
        return q

    def blocked(self, key: str) -> bool:
        with self._lock:
            return len(self._prune(key)) >= self.max_failures

    def record_failure(self, key: str) -> None:
        with self._lock:
            self._prune(key).append(self.clock())

    def reset(self, key: str) -> None:
        with self._lock:
            self._failures.pop(key, None)


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Adds conservative security headers to every response."""

    def __init__(self, app, docs_enabled: bool) -> None:  # noqa: ANN001
        super().__init__(app)
        self.docs_enabled = docs_enabled

    async def dispatch(self, request: Request, call_next) -> Response:  # noqa: ANN001
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
        if not (self.docs_enabled and request.url.path.startswith("/api/docs")):
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        return response
