"""``python tasks.py publish-rules``: (re)publish the approved ruleset to the rule store.

Use it after a failed publish (the Rules screen shows "publish failed") or when the store was replaced.
It reads the active versions from the database, publishes them to the configured store
(``var/rules/active.json`` locally, the versioned S3 object in aws mode), and records the attempt in
``rule_publications`` and the audit log.
"""

from __future__ import annotations

import logging
import sys

from app.config import get_settings
from app.db.conn import connect
from app.rules_service import default_rule_services, publish_active


def main() -> int:
    logging.basicConfig(level=logging.INFO)
    settings = get_settings()
    services = default_rule_services(settings)
    outcome = publish_active(lambda: connect(settings.dsn), services.rule_store, "system")
    if outcome["status"] == "published":
        print(f"published ruleset {outcome['ruleset_hash'][:12]} (store version: {outcome['store_version']})")
        return 0
    print(f"PUBLISH FAILED for ruleset {outcome['ruleset_hash'][:12]}: {outcome['error']}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
