"""Incident consumer: IncidentSource -> validate -> insert incident + events (+ audit) -> ack.

Bad messages go to ``var/spool/rejected/`` locally (a DLQ in AWS). Database outages leave the message
in place so it is retried; they are never dropped.
"""

from __future__ import annotations

import logging
import time
from collections import Counter
from pathlib import Path

import psycopg

from app.config import ROOT, Settings, get_settings, load_yaml_config
from app.db.conn import connect
from app.incident_store import insert_incident
from app.logging_utils import configure_logging
from detector.adapters.local import SpoolSource
from detector.models import InvalidMessageError
from detector.ports import IncidentSource

log = logging.getLogger("trailops.consumer")
POLL_SECONDS = 2.0


def process_batch(source: IncidentSource, dsn: str, max_messages: int = 10) -> Counter[str]:
    """Handle up to ``max_messages``. Returns counters: inserted, duplicate, rejected, retry."""
    counts: Counter[str] = Counter()
    for receipt, body in source.receive(max_messages):
        if isinstance(body, str):
            source.reject(receipt, f"undecodable message: {body[:100]}")
            counts["rejected"] += 1
            continue
        try:
            with connect(dsn) as conn:
                new_id = insert_incident(conn, body)
        except InvalidMessageError as exc:
            log.warning("rejecting %s: %s", receipt, exc)
            source.reject(receipt, f"invalid message: {exc}")
            counts["rejected"] += 1
            continue
        except psycopg.Error as exc:
            log.error("database error for %s, will retry: %s", receipt, type(exc).__name__)
            counts["retry"] += 1
            continue
        source.ack(receipt)
        counts["inserted" if new_id is not None else "duplicate"] += 1
    return counts


def build_source(settings: Settings) -> IncidentSource:
    """Choose the incident source from config (local spool folder in Phase 1)."""
    if settings.trailops_mode == "local":
        spool = Path(load_yaml_config().get("spool_dir", "var/spool"))
        return SpoolSource(spool if spool.is_absolute() else ROOT / spool)
    from detector.adapters.aws import SqsSource

    if not settings.incident_queue_url:
        raise RuntimeError("INCIDENT_QUEUE_URL is required in aws mode")
    return SqsSource(settings.incident_queue_url, settings.incident_dlq_url)


def main() -> None:
    configure_logging()
    settings = get_settings()
    source = build_source(settings)
    log.info("consumer started (mode=%s)", settings.trailops_mode)
    while True:
        try:
            counts = process_batch(source, settings.app_dsn)
        except Exception:
            log.exception("consumer loop error")
            counts = Counter()
        if counts:
            log.info("batch: %s", dict(counts))
        if not counts or counts["retry"]:
            time.sleep(POLL_SECONDS)


if __name__ == "__main__":
    main()
