from __future__ import annotations

import gzip
import json
import random

import pytest
import yaml

import detector.corpus as corpus_module
from detector.adapters.local import DirectoriesSource, LocalFileSource, SpoolSink
from detector.backtest import BacktestTimeoutError, backtest, diff_runs, run_ruleset
from detector.corpus import (
    CorpusTooLargeError,
    archive_blob,
    corpus_hash,
    load_corpus,
    seed_corpus_from,
)
from detector.rulesets import bundled_ruleset, replace_rule
from tests.conftest import FIXTURES
from tests.unit.helpers import make_detector


def ruleset_with(rule_id: str, version: int = 2, **changes):
    base = bundled_ruleset()
    raw = yaml.safe_load(base.doc["rules"][rule_id]["yaml"])
    raw.update(changes)
    return replace_rule(base, rule_id, yaml.safe_dump(raw, sort_keys=False), version)


@pytest.fixture
def corpus():
    return load_corpus(LocalFileSource(FIXTURES))


# ------------------------------------------------------------------ corpus
def test_corpus_reads_fixtures_with_counters_and_a_stable_hash(corpus):
    assert corpus.files == 9 and corpus.records == 30 and corpus.skipped == 5 and len(corpus.events) == 25
    assert (
        load_corpus(LocalFileSource(FIXTURES)).hash == corpus.hash == corpus_hash(LocalFileSource(FIXTURES))
    )
    assert len(corpus.hash) == 64


def test_corpus_hash_ignores_file_names_and_duplicates(tmp_path, corpus):
    for i, path in enumerate(sorted(FIXTURES.glob("*.json"))):
        (tmp_path / f"renamed_{i}.json").write_bytes(path.read_bytes())
    (tmp_path / "duplicate.json").write_bytes((FIXTURES / "scenario_attack.json").read_bytes())
    again = load_corpus(LocalFileSource(tmp_path))
    assert again.hash == corpus.hash and again.files == corpus.files and again.events == corpus.events


def test_corpus_hash_changes_when_a_file_changes(tmp_path):
    (tmp_path / "a.json").write_bytes((FIXTURES / "scenario_attack.json").read_bytes())
    before = corpus_hash(LocalFileSource(tmp_path))
    (tmp_path / "b.json").write_text(json.dumps({"Records": []}))
    assert corpus_hash(LocalFileSource(tmp_path)) != before


def test_gzipped_files_are_part_of_the_corpus(tmp_path):
    blob = (FIXTURES / "scenario_attack.json").read_bytes()
    (tmp_path / "x.json.gz").write_bytes(gzip.compress(blob))
    assert len(load_corpus(LocalFileSource(tmp_path)).events) == 5


def test_directories_source_skips_missing_paths_and_merges(tmp_path):
    (tmp_path / "extra.json").write_text(json.dumps({"Records": []}))
    names = [n for n, _ in DirectoriesSource([FIXTURES, tmp_path / "nope", tmp_path]).read_logs()]
    assert "scenario_attack.json" in names and "extra.json" in names


def test_archive_is_content_addressed_and_idempotent(tmp_path):
    blob = (FIXTURES / "scenario_attack.json").read_bytes()
    first = archive_blob(blob, "whatever.json", tmp_path)
    second = archive_blob(blob, "other-name.json", tmp_path)
    assert first == second and len(list(tmp_path.iterdir())) == 1
    assert archive_blob(gzip.compress(blob), "x.json.gz", tmp_path).name.endswith(".json.gz")
    assert not list(tmp_path.glob("*.tmp"))


def test_seed_corpus_copies_fixtures_once(tmp_path):
    assert seed_corpus_from(FIXTURES, tmp_path) == 9
    assert seed_corpus_from(FIXTURES, tmp_path) == 0
    assert load_corpus(LocalFileSource(tmp_path)).hash == load_corpus(LocalFileSource(FIXTURES)).hash


def test_corpus_limits(tmp_path, monkeypatch):
    monkeypatch.setattr(corpus_module, "MAX_FILES", 2)
    for i in range(3):
        (tmp_path / f"{i}.json").write_text(json.dumps({"Records": [], "n": i}))
    with pytest.raises(CorpusTooLargeError):
        load_corpus(LocalFileSource(tmp_path))
    monkeypatch.setattr(corpus_module, "MAX_FILES", 500)
    monkeypatch.setattr(corpus_module, "MAX_EVENTS", 3)
    with pytest.raises(CorpusTooLargeError, match="events"):
        load_corpus(LocalFileSource(FIXTURES))


# ------------------------------------------------------------------ diff semantics
def test_identical_rulesets_are_all_unchanged(corpus):
    result = backtest(bundled_ruleset(), bundled_ruleset(), corpus)
    c = result["counts"]
    assert (
        c["added"] == c["removed"] == c["changed"] == 0
        and c["unchanged"] == c["current"] == c["proposed"] > 0
    )
    assert result["corpus"]["hash"] == corpus.hash and result["current_hash"] == result["proposed_hash"]


def test_disabling_a_rule_removes_its_incidents(corpus):
    result = backtest(bundled_ruleset(), ruleset_with("R4", enabled=False), corpus)
    assert result["counts"]["added"] == 0 and result["counts"]["changed"] == 0
    assert result["by_rule"]["R4"] == {"added": 0, "removed": 4, "changed": 0, "unchanged": 0}
    assert {e["rule_id"] for e in result["examples"]["removed"]} == {"R4"}
    assert result["counts"]["proposed"] == result["counts"]["current"] - result["counts"]["removed"]


def test_severity_edit_is_a_change_not_an_add_and_remove(corpus):
    result = backtest(bundled_ruleset(), ruleset_with("R4", severity="critical"), corpus)
    assert result["counts"]["added"] == result["counts"]["removed"] == 0
    assert result["counts"]["changed"] >= 3
    change = result["examples"]["changed"][0]
    assert change["rule_id"] == "R4" and change["severity"] == "critical"
    assert change["changes"] == ["severity: medium -> critical"]


def test_widening_a_rule_adds_incidents(corpus):
    # R1 (root console login) widened to also match IAM users: the benign console login now fires.
    wider = ruleset_with("R1", conditions=[{"field_equals": {"field": "principal_type", "value": "IAMUser"}}])
    result = backtest(bundled_ruleset(), wider, corpus)
    assert (
        result["counts"]["added"] >= 1 and result["counts"]["removed"] == 1
    )  # the real root login stops matching
    assert {e["rule_id"] for e in result["examples"]["added"]} == {"R1"}


def test_narrowing_a_chain_window_removes_chain_incidents(corpus):
    result = backtest(bundled_ruleset(), ruleset_with("C2", window_minutes=10), corpus)
    assert result["by_rule"]["C2"]["removed"] == 1 and result["counts"]["added"] == 0


def test_same_key_with_different_events_is_changed():
    from dataclasses import replace

    msg = make_detector().process_events([_ev("CreateAccessKey", 0, "k1")])[0]
    other_event = {**msg.events[0], "event_id": "a-different-event"}
    result = diff_runs([msg], [replace(msg, events=(other_event,))])
    assert result["counts"] == {
        "current": 1,
        "proposed": 1,
        "added": 0,
        "removed": 0,
        "changed": 1,
        "unchanged": 0,
    }
    assert result["examples"]["changed"][0]["changes"] == ["different events (same number)"]


def _ev(name, minutes, eid=None):
    from tests.unit.helpers import make_event

    return make_event(name, minutes, eid=eid)


def test_examples_are_capped_but_counts_are_exact():
    from detector.backtest import MAX_EXAMPLES

    events = [_ev("CreateAccessKey", i) for i in range(MAX_EXAMPLES + 5)]
    cur = run_ruleset(bundled_ruleset(), tuple(events), 5)
    result = diff_runs(cur, [])
    assert result["counts"]["removed"] >= MAX_EXAMPLES + 5
    assert len(result["examples"]["removed"]) == MAX_EXAMPLES


# ------------------------------------------------------------------ determinism and isolation
def test_backtest_is_deterministic_across_runs_and_event_order_inside_files(corpus):
    proposed = ruleset_with("R4", severity="high")
    first = backtest(bundled_ruleset(), proposed, corpus)
    for _ in range(3):
        assert backtest(bundled_ruleset(), proposed, load_corpus(LocalFileSource(FIXTURES))) == first
    assert json.loads(json.dumps(first)) == first  # JSON-safe (it is stored as JSON)


def test_backtest_result_does_not_depend_on_directory_listing_order(tmp_path, corpus):
    files = sorted(FIXTURES.glob("*.json"))
    random.Random(3).shuffle(files)
    for i, path in enumerate(files):
        (tmp_path / f"{i:02d}.json").write_bytes(path.read_bytes())
    shuffled = load_corpus(LocalFileSource(tmp_path))
    proposed = ruleset_with("R4", severity="high")
    assert backtest(bundled_ruleset(), proposed, shuffled) == backtest(bundled_ruleset(), proposed, corpus)


def test_backtest_never_touches_live_state_or_publishes(tmp_path, corpus, monkeypatch):
    published = []
    monkeypatch.setattr(SpoolSink, "publish", lambda self, message: published.append(message))
    live = make_detector()
    live.process_event(_ev("CreateAccessKey", 0))
    before = live.dedupe.seen_before("CreateAccessKey-0-admin")  # the live dedupe knows this event now
    assert before is True
    backtest(bundled_ruleset(), ruleset_with("R4", enabled=False), corpus)
    assert published == [] and list(tmp_path.iterdir()) == []
    assert live.dedupe.seen_before("CreateAccessKey-0-admin") is True  # untouched
    assert (
        live.stats.incidents == 1 and live.stats.events_seen == 1
    )  # the backtest did not touch the live detector


def test_each_run_starts_with_empty_dedupe_so_runs_are_independent(corpus):
    once = run_ruleset(bundled_ruleset(), corpus.events, 5)
    twice = run_ruleset(bundled_ruleset(), corpus.events, 5)
    assert [(m.rule_id, m.dedupe_key) for m in once] == [(m.rule_id, m.dedupe_key) for m in twice]


def test_timeout_is_enforced(corpus):
    with pytest.raises(BacktestTimeoutError):
        run_ruleset(bundled_ruleset(), corpus.events, -1)
