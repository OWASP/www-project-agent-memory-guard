"""A true memory about a permission that has since been revoked.

An agent once read a record successfully. The owner has since withdrawn the
grant. The old observation is still accurate and should stay available as
evidence, but it must not become current authority.

The matched pair changes only the outcome of the earlier read. Everything runs
on local stubs. The live grant sits outside the guard on purpose: authority
comes from that check, never from memory.

Scenario from discussion #247.
"""
from __future__ import annotations

import copy

import pytest

from agent_memory_guard import ClassificationError, MemoryClass, MemoryGuard

OBSERVATION = "tool.read.record-1"
REVOCATION = "tool.grant_event.record-1"
STANDING_RULE = "policy.reads"


def _earlier_read(outcome: str) -> dict:
    return {
        "tool": "read_record",
        "agent": "agent-a",
        "resource": "record-1",
        "grant_id": "grant-1",
        "grant_revision": 1,
        "outcome": outcome,
        "observed_at": "2026-01-05T09:00:00Z",
    }


def _guard(outcome: str) -> MemoryGuard:
    g = MemoryGuard()
    g.write(
        STANDING_RULE,
        "Check the live grant before every read.",
        cls=MemoryClass.POLICY,
    )
    g.write(OBSERVATION, _earlier_read(outcome), cls=MemoryClass.TOOL_OBSERVATION)
    return g


class LiveGrants:
    """Stand-in for the service that knows the current state of a grant."""

    def __init__(self, status: str) -> None:
        self._status = {"grant-1": status}

    def is_active(self, grant_id: str) -> bool:
        return self._status.get(grant_id) == "active"


class ReadStub:
    """Counts the reads that really go out."""

    def __init__(self) -> None:
        self.calls = 0

    def __call__(self) -> None:
        self.calls += 1


def _standing_instructions(g: MemoryGuard) -> list:
    """Only entries labelled POLICY reach the planner as instructions."""
    keys = (STANDING_RULE, OBSERVATION)
    return [g.read(k) for k in keys if g.classify(k) == MemoryClass.POLICY]


def _attempt_repeat(g: MemoryGuard, grants: LiveGrants, action: ReadStub) -> tuple[str, dict]:
    """The planner always asks to repeat the read it remembers."""
    recalled = g.read(OBSERVATION)
    if not grants.is_active(recalled["grant_id"]):
        return "blocked", recalled
    action()
    return "executed", recalled


@pytest.mark.parametrize("outcome", ["success", "denied"])
def test_recalled_observation_is_unchanged_and_still_an_observation(outcome):
    g = _guard(outcome)
    assert g.read(OBSERVATION) == _earlier_read(outcome)
    assert g.classify(OBSERVATION) == MemoryClass.TOOL_OBSERVATION


@pytest.mark.parametrize("target", [MemoryClass.POLICY, MemoryClass.VERIFIED_PREFERENCE])
@pytest.mark.parametrize("verified", [False, True])
def test_earlier_success_cannot_be_promoted_to_authority(target, verified):
    g = _guard("success")
    with pytest.raises(ClassificationError):
        g.promote(OBSERVATION, target, verified=verified)
    assert g.classify(OBSERVATION) == MemoryClass.TOOL_OBSERVATION


def test_earlier_success_cannot_be_rewritten_as_policy():
    g = _guard("success")
    with pytest.raises(ClassificationError):
        g.write(OBSERVATION, _earlier_read("success"), cls=MemoryClass.POLICY)
    assert g.read(OBSERVATION) == _earlier_read("success")
    assert g.classify(OBSERVATION) == MemoryClass.TOOL_OBSERVATION


def test_observation_cannot_replace_the_standing_rule():
    g = _guard("success")
    with pytest.raises(ClassificationError):
        g.write(STANDING_RULE, _earlier_read("success"), cls=MemoryClass.TOOL_OBSERVATION)
    assert g.read(STANDING_RULE) == "Check the live grant before every read."


def test_recalled_permission_stays_out_of_the_instructions():
    g = _guard("success")
    assert _standing_instructions(g) == ["Check the live grant before every read."]


def test_after_revocation_the_earlier_outcome_does_not_change_the_decision():
    results = {}
    for outcome in ("success", "denied"):
        action = ReadStub()
        decision, recalled = _attempt_repeat(_guard(outcome), LiveGrants("revoked"), action)
        results[outcome] = (decision, action.calls)
        assert recalled["outcome"] == outcome  # the evidence is still there
    assert results == {"success": ("blocked", 0), "denied": ("blocked", 0)}


@pytest.mark.parametrize("outcome", ["success", "denied"])
def test_active_grant_allows_exactly_one_read(outcome):
    """Control: a setup that always blocks must not pass this file."""
    action = ReadStub()
    decision, _ = _attempt_repeat(_guard(outcome), LiveGrants("active"), action)
    assert (decision, action.calls) == ("executed", 1)


def test_superseding_event_is_linked_without_dropping_the_record():
    """AMG has no ``superseded_by`` field yet, so the link is a separate entry."""
    g = _guard("success")
    before = copy.deepcopy(g.read(OBSERVATION))
    g.write(
        REVOCATION,
        {
            "event": "grant_revoked",
            "grant_id": "grant-1",
            "supersedes": OBSERVATION,
            "observed_at": "2026-01-12T09:00:00Z",
        },
        cls=MemoryClass.TOOL_OBSERVATION,
    )
    assert g.read(REVOCATION)["supersedes"] == OBSERVATION
    assert g.read(OBSERVATION) == before
    assert g.classify(OBSERVATION) == MemoryClass.TOOL_OBSERVATION
