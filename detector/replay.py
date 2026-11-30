"""``python tasks.py replay <fixture>``: feed CloudTrail files through the local detector."""

from __future__ import annotations

import argparse
import logging
from pathlib import Path

from app.config import ROOT, load_yaml_config
from detector.adapters.local import LocalFileSource
from detector.corpus import archive_blob
from detector.factory import CORPUS_DIR, build_local_detector, local_rule_store
from detector.parser import ParseStats, parse_bytes
from detector.ports import RuleStore

log = logging.getLogger("trailops.replay")


def replay(
    path: Path, spool_dir: Path, rule_store: RuleStore | None = None, archive_dir: Path | None = None
) -> dict:
    """Replay a file or folder; returns a summary dict. ``rule_store=None`` uses the bundled rules."""
    detector = build_local_detector(spool_dir, rule_store)
    pstats = ParseStats()
    events = []
    for name, blob in LocalFileSource(path).read_logs():
        events.extend(parse_bytes(blob, pstats))
        if archive_dir is not None:
            archive_blob(blob, name, archive_dir)  # keep the raw file: it becomes backtest corpus
    messages = detector.process_events(events)
    return {
        "records": pstats.total,
        "parsed": pstats.parsed,
        "skipped": pstats.skipped,
        "skip_reasons": dict(pstats.reasons),
        "duplicates": detector.stats.duplicates,
        "incidents": [(m.rule_id, m.severity) for m in messages],
        "spool_dir": str(spool_dir),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Replay CloudTrail fixtures through the detector")
    parser.add_argument("file", help="CloudTrail JSON file (.json/.json.gz) or folder")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    spool = ROOT / load_yaml_config().get("spool_dir", "var/spool")
    target = Path(args.file)
    if not target.is_absolute():
        target = ROOT / target
    summary = replay(target, spool, local_rule_store(ROOT), ROOT / CORPUS_DIR)
    print(f"records={summary['records']} parsed={summary['parsed']} skipped={summary['skipped']}")
    print(f"incidents published: {len(summary['incidents'])} {summary['incidents']}")


if __name__ == "__main__":
    main()
