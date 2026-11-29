"""Incident consumer service (implemented in Part 5)."""

from __future__ import annotations

import logging
import time

log = logging.getLogger("trailops.consumer")


def main() -> None:
    """Idle placeholder loop until Part 5."""
    logging.basicConfig(level=logging.INFO)
    log.info("consumer started")
    while True:
        time.sleep(30)


if __name__ == "__main__":
    main()
