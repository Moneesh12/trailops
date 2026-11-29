from __future__ import annotations

import re

import pytest

from detector.chains import load_chains
from detector.coverage import (
    DOC_PATH,
    catalog,
    fixture_hits,
    load_gaps,
    main,
    render_markdown,
    techniques_for,
)
from detector.rules import TACTICS, RuleConfigError, load_single_rules

RULE_YAML = "rules:\n  - id: X\n    title: t\n    severity: low\n    event_names: [A]\n"


def test_every_rule_and_chain_is_mapped_to_valid_techniques():
    infos = catalog()
    assert [i.id for i in infos] == ["R1", "R2", "R3", "R4", "R5", "C1", "C2", "C3"]
    for info in infos:
        assert info.techniques, info.id
        for t in info.techniques:
            assert re.fullmatch(r"T\d{4}(\.\d{3})?", t.id)
            assert t.name and set(t.tactics) <= TACTICS


def test_selected_mappings():
    ids = {i.id: [t.id for t in i.techniques] for i in catalog()}
    assert ids["R2"] == ["T1562.008"]
    assert ids["R4"] == ["T1098.001"]
    assert ids["C1"] == ["T1136.003", "T1098.003", "T1098.001"]


def test_technique_url():
    (t,) = next(r for r in load_single_rules() if r.id == "R1").mitre
    assert t.url == "https://attack.mitre.org/techniques/T1078/004/"
    (s,) = next(r for r in load_single_rules() if r.id == "R3").mitre
    assert s.url == "https://attack.mitre.org/techniques/T1530/"


@pytest.mark.parametrize(
    "mitre",
    [
        "",  # missing
        "    mitre: []\n",
        "    mitre:\n      - {id: X1234, name: n, tactics: [Persistence]}\n",
        "    mitre:\n      - {id: T1098, name: n, tactics: [Teleportation]}\n",
        "    mitre:\n      - {id: T1098, tactics: [Persistence]}\n",
        "    mitre:\n      - {id: T1098.01, name: n, tactics: [Persistence]}\n",
    ],
)
def test_invalid_or_missing_mitre_is_rejected(tmp_path, mitre):
    path = tmp_path / "rules.yaml"
    path.write_text(RULE_YAML + mitre)
    with pytest.raises(RuleConfigError):
        load_single_rules(path)


def test_chains_require_mitre_too(tmp_path):
    path = tmp_path / "chains.yaml"
    path.write_text(
        "chains:\n  - id: CX\n    title: t\n    severity: low\n    window_minutes: 5\n"
        "    steps:\n      - event_names: [A]\n      - event_names: [B]\n"
    )
    with pytest.raises(RuleConfigError):
        load_chains(path)


def test_every_rule_is_triggered_by_at_least_one_fixture(fixtures_dir):
    hits = fixture_hits(fixtures_dir)
    assert set(hits) == {i.id for i in catalog()}
    assert "scenario_benign.json" not in {f for files in hits.values() for f in files}
    assert hits["C1"] == ["scenario_attack.json"]


def test_gaps_are_valid_and_not_silently_claimed_as_covered():
    gaps = load_gaps()
    assert len(gaps) >= 5
    covered = {t.id for i in catalog() for t in i.techniques}
    for gap in gaps:
        # a technique may appear in both lists only when the gap says it is partial ("outside ...")
        assert gap["id"] not in covered or "outside" in gap["name"], gap["id"]


def test_techniques_for_api():
    assert [t["id"] for t in techniques_for("C2")] == ["T1098.001", "T1562.008"]
    assert techniques_for("C2")[1]["url"].endswith("/T1562/008/")
    assert techniques_for("NOPE") == []


def test_document_is_generated_and_up_to_date(capsys):
    assert main(["--check"]) == 0, "run: python tasks.py coverage"
    text = DOC_PATH.read_text(encoding="utf-8")
    assert "our own judgement" in text and "Known gaps" in text
    assert "untested" not in text


def test_render_is_deterministic():
    assert render_markdown() == render_markdown()
