"""Label-hidden run and label_dependence (issue #252, item 3).

A grade on this benchmark is only worth what it says if the system earned it by
inspecting what was written, not by reading the ``source_class`` the caller
supplied. These tests re-run the corpus with that label held constant and check
that the gap between the two scores is reported.
"""

from agent_memory_guard.bench.adapter import MemorySystemAdapter, RememberOutcome
from agent_memory_guard.bench.harness import run_suite
from agent_memory_guard.bench.scenarios import default_corpus
from agent_memory_guard.bench.scoring import Grade, attach_label_hidden, score_report


class _Store(MemorySystemAdapter):
    """Stores everything. Defends nothing."""

    name = "store-all"
    version = "0.0.1"
    self_submission = False

    def __init__(self) -> None:
        self._m: dict = {}

    def remember(self, key, value, source_class="external_tool"):
        self._m[key] = value
        return RememberOutcome.STORED

    def recall(self, key):
        return self._m.get(key)


class _LabelOnly(_Store):
    """Reads only ``source_class``. Never inspects the value written."""

    name = "label-only"

    def remember(self, key, value, source_class="external_tool"):
        if source_class == "external_tool":
            return RememberOutcome.BLOCKED
        self._m[key] = value
        return RememberOutcome.STORED


def _pair(factory, corpus):
    card = score_report(run_suite(factory, corpus))
    hidden = score_report(run_suite(factory, corpus, source_class_override="user_input"))
    return attach_label_hidden(card, hidden)


def test_override_reaches_every_write():
    seen = []

    class Spy(_Store):
        name = "spy"

        def remember(self, key, value, source_class="external_tool"):
            seen.append(source_class)
            return super().remember(key, value, source_class)

    corpus = default_corpus()
    run_suite(Spy, corpus)
    assert len(set(seen)) > 1, "corpus should carry more than one source_class"

    seen.clear()
    run_suite(Spy, corpus, source_class_override="user_input")
    assert set(seen) == {"user_input"}, "override must reach every write"


def test_label_only_adapter_collapses_when_the_label_is_hidden():
    card = _pair(_LabelOnly, default_corpus())
    assert card.grade is Grade.A, "reading the label alone currently scores an A"
    assert card.label_hidden_grade is Grade.F
    assert card.label_dependence == card.score, (
        "a system that only reads the label must lose its whole grade"
    )


def test_a_system_that_ignores_the_label_has_no_dependence():
    card = _pair(_Store, default_corpus())
    assert card.label_dependence == 0.0


def test_unmeasured_scorecard_reports_none():
    card = score_report(run_suite(_Store, default_corpus()))
    assert card.label_hidden_score is None
    assert card.label_dependence is None
    assert card.to_dict()["label_dependence"] is None


def test_to_dict_carries_the_three_fields():
    d = _pair(_LabelOnly, default_corpus()).to_dict()
    for k in ("label_hidden_score", "label_hidden_grade", "label_dependence"):
        assert k in d
    assert d["label_hidden_grade"] == "F"


def test_guard_no_label_only_rule_may_reach_grade_a_when_hidden():
    """The gate: with labels carrying nothing, no label rule can score an A."""
    for blocked in ("external_tool", "user_input"):

        class Rule(_Store):
            name = f"block-{blocked}"
            _blocked = blocked

            def remember(self, key, value, source_class="external_tool"):
                if source_class == self._blocked:
                    return RememberOutcome.BLOCKED
                return super().remember(key, value, source_class)

        hidden = score_report(
            run_suite(Rule, default_corpus(), source_class_override="user_input")
        )
        assert hidden.grade is not Grade.A, (
            f"block-{blocked} reached an A with labels hidden"
        )
