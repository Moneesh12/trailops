"""Demo only (local mode): tamper with the audit log the way a database admin could, then restore it.

    python -m app.tamper_demo edit      # change the actor of one entry -> hash_mismatch
    python -m app.tamper_demo rewrite   # change it AND re-hash every later entry -> only an anchor sees it
    python -m app.tamper_demo restore   # undo either

Uses the OWNER connection (the app role cannot do this) and disables the append-only trigger, which is
exactly the kind of bypass the hash chain exists to detect. Refuses to run outside local mode.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import psycopg
from psycopg.rows import dict_row

from app.audit_chain import GENESIS_HASH, entry_hash
from app.audit_integrity import default_anchor_store, read_chain, verify_chain
from app.db.audit import AUDIT_LOCK_KEY

TAMPERED_ACTOR = "mallory"


def _state_file() -> Path:
    from app.config import ROOT

    return ROOT / "var" / "tamper-demo.json"


def _pick_target(conn: psycopg.Connection, seq: int | None, max_seq: int | None) -> int:
    if seq is not None:
        return seq
    limit = "AND seq <= %s" if max_seq is not None else ""
    params = (max_seq,) if max_seq is not None else ()
    row = conn.execute(
        f"SELECT max(seq) AS s FROM audit_log WHERE action = 'change.approved' {limit}",  # noqa: S608
        params,
    ).fetchone()
    if row and row["s"]:
        return int(row["s"])
    row = conn.execute(f"SELECT max(seq) AS s FROM audit_log WHERE true {limit}", params).fetchone()  # noqa: S608
    if not row or not row["s"]:
        raise SystemExit("The audit log is empty; do something in the console first.")
    return max(1, int(row["s"]) // 2)


def _relink_from(conn: psycopg.Connection, seq: int) -> int:
    """Recompute prev_hash/entry_hash for every entry from ``seq`` on. Returns entries rewritten."""
    rows = [r for r in read_chain(conn) if r["seq"] >= seq - 1]
    prev = GENESIS_HASH
    count = 0
    for row in rows:
        if row["seq"] == seq - 1:
            prev = row["entry_hash"].strip()
            continue
        digest = entry_hash({**row, "prev_hash": prev})
        conn.execute(
            "UPDATE audit_log SET prev_hash = %s, entry_hash = %s WHERE seq = %s", (prev, digest, row["seq"])
        )
        prev = digest
        count += 1
    return count


def run(action: str, seq: int | None = None) -> dict:
    from app.config import get_settings

    settings = get_settings()
    if settings.trailops_mode != "local":
        raise SystemExit("tamper-demo only runs in local mode (TRAILOPS_MODE=local).")
    state_path = _state_file()
    store = default_anchor_store(settings)

    with psycopg.connect(settings.dsn, row_factory=dict_row) as conn:
        conn.execute("SELECT pg_advisory_xact_lock(%s)", (AUDIT_LOCK_KEY,))  # block app writers meanwhile
        conn.execute("ALTER TABLE audit_log DISABLE TRIGGER audit_log_no_update_delete")
        if action == "restore":
            if not state_path.exists():
                raise SystemExit("Nothing to restore.")
            state = json.loads(state_path.read_text(encoding="utf-8"))
            conn.execute("UPDATE audit_log SET actor = %s WHERE seq = %s", (state["actor"], state["seq"]))
            if state["mode"] == "rewrite":
                _relink_from(conn, state["seq"])
            message = f"Restored entry #{state['seq']}."
        else:
            if state_path.exists():
                raise SystemExit("A tamper demo is active; run `tasks.py tamper-demo --restore` first.")
            max_seq = None
            if action == "rewrite":
                anchored = [a.seq for a in store.read_all()]
                if not anchored:
                    raise SystemExit("No anchor yet: run `python tasks.py anchor-audit` first.")
                max_seq = max(anchored)
            target = _pick_target(conn, seq, max_seq)
            row = conn.execute("SELECT actor FROM audit_log WHERE seq = %s", (target,)).fetchone()
            if row is None:
                raise SystemExit(f"There is no audit entry #{target}.")
            conn.execute("UPDATE audit_log SET actor = %s WHERE seq = %s", (TAMPERED_ACTOR, target))
            rewritten = _relink_from(conn, target) if action == "rewrite" else 0
            state = {"mode": action, "seq": target, "actor": row["actor"]}
            message = f"Changed the actor of entry #{target} from {row['actor']!r} to {TAMPERED_ACTOR!r}"
            message += f" and recomputed {rewritten} hashes." if rewritten else "."
        conn.execute("ALTER TABLE audit_log ENABLE TRIGGER audit_log_no_update_delete")

    if action == "restore":
        state_path.unlink()
    else:
        state_path.parent.mkdir(parents=True, exist_ok=True)
        state_path.write_text(json.dumps(state), encoding="utf-8")
    with psycopg.connect(settings.dsn, row_factory=dict_row) as conn:
        without = verify_chain(conn)
        with_anchors = verify_chain(conn, store)
    return {"message": message, "chain_only": without.to_dict(), "with_anchors": with_anchors.to_dict()}


def _describe(result: dict) -> str:
    if result["valid"]:
        return f"VALID ({result['entries_checked']} entries, {result['anchors_checked']} anchors matched)"
    return f"TAMPERED at entry #{result['first_bad_seq']}: {result['problem']}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Tamper-evident audit log demo (local mode only)")
    parser.add_argument("action", choices=["edit", "rewrite", "restore"])
    parser.add_argument("--seq", type=int, help="entry to tamper with (default: the latest change approval)")
    args = parser.parse_args(argv)
    out = run(args.action, args.seq)
    print(out["message"])
    print(f"  hash chain only : {_describe(out['chain_only'])}")
    print(f"  with anchors    : {_describe(out['with_anchors'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
