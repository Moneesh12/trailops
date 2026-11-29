"""Fast bcrypt hashing for tests."""

from __future__ import annotations

import bcrypt


def hash_password_for_tests(password: str, rounds: int = 4) -> str:
    """bcrypt hash with a low cost factor."""
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=rounds)).decode("ascii")
