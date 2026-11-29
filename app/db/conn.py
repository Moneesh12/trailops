"""Connection helpers. Plain psycopg 3, parameterised SQL only."""

from __future__ import annotations

import psycopg
from psycopg.rows import dict_row


def connect(dsn: str) -> psycopg.Connection:
    """Open a connection returning dict rows. Use as a context manager: commit on success."""
    return psycopg.connect(dsn, row_factory=dict_row)  # type: ignore[arg-type]
