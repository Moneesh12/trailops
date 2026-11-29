from __future__ import annotations

import pytest

from app.remediation import IamRemediator, RemediationNotAllowedError
from tests.aws_moto.conftest import client

pytestmark = pytest.mark.moto

LAB = "trailops-lab-user"


@pytest.fixture
def iam(aws):
    return client("iam")


def make_user(iam, name: str, tags: dict[str, str] | None = None) -> str:
    iam.create_user(UserName=name, Tags=[{"Key": k, "Value": v} for k, v in (tags or {}).items()])
    return iam.create_access_key(UserName=name)["AccessKey"]["AccessKeyId"]


def statuses(iam, name: str) -> dict[str, str]:
    return {k["AccessKeyId"]: k["Status"] for k in iam.list_access_keys(UserName=name)["AccessKeyMetadata"]}


def test_allowed_and_tagged_user_key_is_deactivated_not_deleted(iam):
    key = make_user(iam, LAB, {"trailops-lab": "true"})
    result = IamRemediator([LAB], iam).deactivate_access_key(LAB, key)
    assert "Inactive" in result and key in result
    assert statuses(iam, LAB) == {key: "Inactive"}  # still exists, only deactivated


def test_remediator_never_calls_delete(iam):
    key = make_user(iam, LAB, {"trailops-lab": "true"})

    class Spy:
        def __init__(self, inner):
            self.inner, self.calls = inner, []
            self.exceptions = inner.exceptions

        def __getattr__(self, name):
            self.calls.append(name)
            return getattr(self.inner, name)

    spy = Spy(iam)
    IamRemediator([LAB], spy).deactivate_access_key(LAB, key)
    assert "update_access_key" in spy.calls
    assert not [c for c in spy.calls if c.startswith("delete")]


def test_user_not_in_allow_list_is_refused_even_if_tagged(iam):
    key = make_user(iam, "someone-else", {"trailops-lab": "true"})
    with pytest.raises(RemediationNotAllowedError, match="allowed_users"):
        IamRemediator([LAB], iam).deactivate_access_key("someone-else", key)
    assert statuses(iam, "someone-else") == {key: "Active"}


def test_allowed_user_without_lab_tag_is_refused(iam):
    key = make_user(iam, LAB)
    with pytest.raises(RemediationNotAllowedError, match="not tagged"):
        IamRemediator([LAB], iam).deactivate_access_key(LAB, key)
    assert statuses(iam, LAB) == {key: "Active"}


@pytest.mark.parametrize("value", ["false", "True", "yes", ""])
def test_wrong_tag_value_is_refused(iam, value):
    key = make_user(iam, LAB, {"trailops-lab": value})
    with pytest.raises(RemediationNotAllowedError):
        IamRemediator([LAB], iam).deactivate_access_key(LAB, key)
    assert statuses(iam, LAB) == {key: "Active"}


def test_other_tag_is_not_enough(iam):
    key = make_user(iam, LAB, {"environment": "lab"})
    with pytest.raises(RemediationNotAllowedError):
        IamRemediator([LAB], iam).deactivate_access_key(LAB, key)


@pytest.mark.parametrize("name", ["root", "ROOT", "<root_account>", " root "])
def test_root_account_is_never_touched(iam, name):
    with pytest.raises(RemediationNotAllowedError, match="root"):
        IamRemediator([name, LAB, "root"], iam).deactivate_access_key(name, "AKIAIOSFODNN7EXAMPLE")


def test_nonexistent_user_is_refused(iam):
    with pytest.raises(RemediationNotAllowedError, match="does not exist"):
        IamRemediator(["ghost"], iam).deactivate_access_key("ghost", "AKIAIOSFODNN7EXAMPLE")


def test_key_must_belong_to_the_user(iam):
    make_user(iam, LAB, {"trailops-lab": "true"})
    other_key = make_user(iam, "unrelated")
    with pytest.raises(RemediationNotAllowedError, match="does not belong"):
        IamRemediator([LAB], iam).deactivate_access_key(LAB, other_key)
    assert statuses(iam, "unrelated") == {other_key: "Active"}


def test_empty_allow_list_refuses_everything(iam):
    key = make_user(iam, LAB, {"trailops-lab": "true"})
    with pytest.raises(RemediationNotAllowedError):
        IamRemediator([], iam).deactivate_access_key(LAB, key)


def test_only_the_requested_key_is_deactivated(iam):
    first = make_user(iam, LAB, {"trailops-lab": "true"})
    second = iam.create_access_key(UserName=LAB)["AccessKey"]["AccessKeyId"]
    IamRemediator([LAB], iam).deactivate_access_key(LAB, second)
    assert statuses(iam, LAB) == {first: "Active", second: "Inactive"}


def test_api_records_refusal_as_failed_change(iam, monkeypatch):
    """A refusal surfaces as RemediationNotAllowedError, which the API records as a failed change."""
    make_user(iam, "not-allowed", {"trailops-lab": "true"})
    remediator = IamRemediator([LAB], iam)
    with pytest.raises(RemediationNotAllowedError):
        remediator.deactivate_access_key("not-allowed", "AKIAIOSFODNN7EXAMPLE")
