from __future__ import annotations

import pytest

from detector.coverage import catalog, runbook_for
from detector.rules import RuleConfigError, load_single_rules, parse_runbook

GOOD = {"summary": "s", "triage": ["t"], "containment": ["Manual: c"]}
MITRE = "    mitre:\n      - {id: T1098, name: n, tactics: [Persistence]}\n"


def test_every_rule_and_chain_has_a_complete_runbook():
    for info in catalog():
        rb = info.runbook
        assert rb is not None, info.id
        assert len(rb.summary) > 40, info.id
        assert rb.triage and rb.containment, info.id


def test_containment_steps_say_where_they_happen():
    for info in catalog():
        for step in info.runbook.containment:
            assert step.startswith(("In TrailOps:", "Manual:")), (info.id, step)


def test_only_supported_actions_are_promised_in_trailops():
    """TrailOps only automates access-key deactivation, so in-app steps must not promise anything else."""
    for info in catalog():
        for step in info.runbook.containment:
            if step.startswith("In TrailOps:"):
                assert "deactivate" in step or "problem" in step, (info.id, step)


def test_runbook_for_api():
    rb = runbook_for("C1")
    assert set(rb) == {"summary", "triage", "containment", "false_positives"}
    assert any("suggested change" in s for s in rb["containment"])
    assert runbook_for("NOPE") is None


def test_summary_whitespace_is_normalised():
    rb = parse_runbook({**GOOD, "summary": "  two\n   lines  "}, "X")
    assert rb.summary == "two lines" and rb.false_positives == ()


@pytest.mark.parametrize(
    "raw",
    [
        None,
        "text",
        {**GOOD, "summary": "  "},
        {**GOOD, "triage": []},
        {**GOOD, "containment": "do it"},
        {**GOOD, "containment": ["ok", ""]},
        {**GOOD, "false_positives": "none"},
        {**GOOD, "extra": ["x"]},
    ],
)
def test_invalid_runbooks_rejected(raw):
    with pytest.raises(RuleConfigError):
        parse_runbook(raw, "X")


def test_rule_without_runbook_fails_to_load(tmp_path):
    path = tmp_path / "rules.yaml"
    path.write_text("rules:\n  - id: X\n    title: t\n    severity: low\n    event_names: [A]\n" + MITRE)
    with pytest.raises(RuleConfigError, match="runbook"):
        load_single_rules(path)
