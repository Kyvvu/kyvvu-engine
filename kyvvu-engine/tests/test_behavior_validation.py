"""Specification tests for Behavior combination validation.

Every valid (step_type, verb) pair defined in VALID_COMBINATIONS
must construct without error. Every invalid pair must raise ValueError.

The tests are grouped by step type so failures are easy to locate.
"""

from datetime import datetime, timezone

import pytest
from pydantic import ValidationError

from kyvvu_engine.schemas import (
    TASK_BOUNDARY_KINDS,
    VALID_COMBINATIONS,
    ActionKind,
    Behavior,
    Verb,
)

# ---------------------------------------------------------------------------
# Helper
# ---------------------------------------------------------------------------


def _b(step_type: ActionKind, verb=None) -> Behavior:
    """Construct a minimal Behavior with the given classification pair."""
    return Behavior(
        agent_id="a",
        task_id="t",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=step_type,
        verb=verb,
        step_name="test_step",
    )


# ---------------------------------------------------------------------------
# Valid combinations — one test per step_type group
# ---------------------------------------------------------------------------


class TestValidCombinations:
    """Every tuple in VALID_COMBINATIONS must construct successfully."""

    def test_task_start(self):
        b = _b(ActionKind.task_start)
        assert b.kind == ActionKind.task_start
        assert b.verb is None

    def test_task_end(self):
        assert _b(ActionKind.task_end).kind == ActionKind.task_end

    def test_task_error(self):
        assert _b(ActionKind.task_error).kind == ActionKind.task_error

    def test_task_idle(self):
        assert _b(ActionKind.task_idle).kind == ActionKind.task_idle

    def test_step_resource_get(self):
        b = _b(ActionKind.step_resource, Verb.GET)
        assert b.verb == Verb.GET

    def test_step_resource_post(self):
        assert _b(ActionKind.step_resource, Verb.POST).verb == Verb.POST

    def test_step_resource_patch(self):
        assert _b(ActionKind.step_resource, Verb.PATCH).verb == Verb.PATCH

    def test_step_resource_delete(self):
        assert _b(ActionKind.step_resource, Verb.DELETE).verb == Verb.DELETE

    def test_step_message_get(self):
        assert _b(ActionKind.step_message, Verb.GET).verb == Verb.GET

    def test_step_message_post(self):
        assert _b(ActionKind.step_message, Verb.POST).verb == Verb.POST

    def test_step_self_get(self):
        assert _b(ActionKind.step_self, Verb.GET).verb == Verb.GET

    def test_step_self_post(self):
        assert _b(ActionKind.step_self, Verb.POST).verb == Verb.POST

    def test_step_self_patch(self):
        assert _b(ActionKind.step_self, Verb.PATCH).verb == Verb.PATCH

    def test_step_self_delete(self):
        assert _b(ActionKind.step_self, Verb.DELETE).verb == Verb.DELETE

    def test_step_model_no_verb(self):
        b = _b(ActionKind.step_model, None)
        assert b.kind == ActionKind.step_model
        assert b.verb is None

    def test_step_credential_get(self):
        b = _b(ActionKind.step_credential, Verb.GET)
        assert b.kind == ActionKind.step_credential

    def test_step_credential_post(self):
        assert _b(ActionKind.step_credential, Verb.POST).verb == Verb.POST

    def test_step_credential_patch(self):
        assert _b(ActionKind.step_credential, Verb.PATCH).verb == Verb.PATCH

    def test_step_credential_delete(self):
        assert _b(ActionKind.step_credential, Verb.DELETE).verb == Verb.DELETE

    def test_step_exec_no_verb(self):
        b = _b(ActionKind.step_exec)
        assert b.verb is None

    def test_step_gate_no_verb(self):
        b = _b(ActionKind.step_gate)
        assert b.verb is None

    def test_step_unknown_no_verb(self):
        b = _b(ActionKind.step_unknown)
        assert b.verb is None

    def test_valid_combinations_has_expected_count(self):
        """VALID_COMBINATIONS has exactly 22 entries (from spec)."""
        assert len(VALID_COMBINATIONS) == 22


# ---------------------------------------------------------------------------
# Invalid combinations — must raise ValueError
# ---------------------------------------------------------------------------


class TestInvalidCombinations:
    """Tuples not in VALID_COMBINATIONS must be rejected at construction."""

    def test_task_start_with_verb(self):
        with pytest.raises(ValueError, match="Invalid behavior combination"):
            _b(ActionKind.task_start, Verb.GET)

    def test_task_end_with_verb(self):
        with pytest.raises(ValueError):
            _b(ActionKind.task_end, Verb.POST)

    def test_task_error_with_verb(self):
        with pytest.raises(ValueError):
            _b(ActionKind.task_error, Verb.DELETE)

    def test_task_idle_with_verb(self):
        with pytest.raises(ValueError):
            _b(ActionKind.task_idle, Verb.PATCH)

    def test_step_model_get_invalid(self):
        """step.model takes no verb."""
        with pytest.raises(ValueError):
            _b(ActionKind.step_model, Verb.GET)

    def test_step_model_patch_invalid(self):
        with pytest.raises(ValueError):
            _b(ActionKind.step_model, Verb.PATCH)

    def test_step_model_delete_invalid(self):
        with pytest.raises(ValueError):
            _b(ActionKind.step_model, Verb.DELETE)

    def test_step_model_post_invalid(self):
        with pytest.raises(ValueError):
            _b(ActionKind.step_model, Verb.POST)

    def test_step_credential_no_verb_invalid(self):
        with pytest.raises(ValueError):
            _b(ActionKind.step_credential, None)

    def test_step_message_patch_invalid(self):
        """step.message only allows GET and POST."""
        with pytest.raises(ValueError):
            _b(ActionKind.step_message, Verb.PATCH)

    def test_step_message_delete_invalid(self):
        with pytest.raises(ValueError):
            _b(ActionKind.step_message, Verb.DELETE)

    def test_step_exec_with_verb(self):
        """step.exec carries no verb."""
        with pytest.raises(ValueError):
            _b(ActionKind.step_exec, Verb.POST)

    def test_step_gate_with_verb(self):
        with pytest.raises(ValueError):
            _b(ActionKind.step_gate, Verb.GET)

    def test_step_unknown_with_verb(self):
        with pytest.raises(ValueError):
            _b(ActionKind.step_unknown, Verb.DELETE)

    def test_step_resource_no_verb_invalid(self):
        """step.resource always requires a verb."""
        with pytest.raises(ValueError):
            _b(ActionKind.step_resource, None)


# ---------------------------------------------------------------------------
# Field defaults
# ---------------------------------------------------------------------------


class TestBehaviorDefaults:
    """Verify field defaults and optional fields."""

    def test_step_is_none_by_default(self):
        """step is None for an intended (pre-execution) behavior."""
        b = _b(ActionKind.step_model, None)
        assert b.seq is None

    def test_output_is_none_by_default(self):
        b = _b(ActionKind.step_model, None)
        assert b.output is None

    def test_input_is_none_by_default(self):
        b = _b(ActionKind.step_model, None)
        assert b.input is None

    def test_properties_defaults_to_empty_dict(self):
        b = _b(ActionKind.step_model, None)
        assert b.properties == {}

    def test_properties_can_carry_nested_groups(self):
        b = Behavior(
            agent_id="a",
            task_id="t",
            timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
            kind=ActionKind.step_model,
            verb=None,
            step_name="llm",
            properties={
                "model": "gpt-4o",
                "provider": "openai",
                "target": {"zone": "external"},
                "data": {"contains_pii": True},
            },
        )
        assert b.properties["model"] == "gpt-4o"
        assert b.properties["provider"] == "openai"
        assert b.properties["target"]["zone"] == "external"
        assert b.properties["data"]["contains_pii"] is True

    def test_step_type_value_is_dotted_string(self):
        """ActionKind enum values use dotted notation (e.g. 'step.model')."""
        assert ActionKind.step_model.value == "step.model"
        assert ActionKind.task_start.value == "task.start"
        assert ActionKind.step_resource.value == "step.resource"


# ---------------------------------------------------------------------------
# The two namespaces
# ---------------------------------------------------------------------------


class TestTwoNamespaces:
    """The twelve step types split across ``task.*`` and ``step.*``.

    These are not tautologies. ``TASK_BOUNDARY_KINDS`` is a hand-maintained
    frozenset, so it can drift from the naming convention the moment a
    thirteenth type is added and someone forgets to update it. Comparing the two
    is what catches that.
    """

    def test_every_step_type_is_in_one_of_the_two_namespaces(self):
        """Every ActionKind value is prefixed ``task.`` or ``step.``."""
        for st in ActionKind:
            assert st.value.startswith(("task.", "step.")), f"{st.name} = {st.value!r}"

    def test_boundary_set_is_exactly_the_task_namespace(self):
        """TASK_BOUNDARY_KINDS equals the ``task.``-prefixed types."""
        by_prefix = {st for st in ActionKind if st.value.startswith("task.")}
        assert TASK_BOUNDARY_KINDS == by_prefix

    def test_the_other_eight_are_behavioral_steps(self):
        """Everything outside the boundary set is ``step.``-prefixed."""
        behavioral = set(ActionKind) - TASK_BOUNDARY_KINDS
        assert len(behavioral) == 8
        for st in behavioral:
            assert st.value.startswith("step."), f"{st.name} = {st.value!r}"

    def test_task_boundary_values(self):
        """The four task-boundary types spell out their lifecycle event."""
        assert ActionKind.task_start.value == "task.start"
        assert ActionKind.task_end.value == "task.end"
        assert ActionKind.task_error.value == "task.error"
        assert ActionKind.task_idle.value == "task.idle"

    def test_behavior_has_no_granularity_attribute(self):
        """Behavior exposes only its declared model fields."""
        b = _b(ActionKind.step_model, None)
        assert not hasattr(b, "granularity")

    def test_granularity_is_not_serialised(self):
        """Behavior dumps contain only declared model fields."""
        b = _b(ActionKind.step_model, None)
        assert "granularity" not in b.model_dump()
        assert "granularity" not in b.model_dump_json()

    def test_serialized_behavior_round_trips(self):
        """model_dump() output must load back unchanged.

        Every key ``model_dump()`` emits is an accepted input, so the
        round-trip holds for any Behavior with no special-casing.
        """
        original = _b(ActionKind.task_start)
        dumped = original.model_dump()
        assert Behavior(**dumped).kind is ActionKind.task_start
        assert Behavior.model_validate(dumped).kind is ActionKind.task_start

    def test_task_boundary_behavior_round_trips(self):
        """Each task-boundary Behavior survives model dump/load unchanged."""
        for st in (
            ActionKind.task_start,
            ActionKind.task_end,
            ActionKind.task_error,
            ActionKind.task_idle,
        ):
            assert Behavior(**_b(st).model_dump()).kind is st


class TestRetiredKeysFailLoudly:
    """A retired input key raises, and the error names the replacement."""

    def test_granularity_kwarg_is_rejected(self):
        with pytest.raises(ValidationError, match="granularity is derived"):
            Behavior(
                agent_id="a",
                task_id="t",
                timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
                kind=ActionKind.step_model,
                verb=None,
                step_name="llm",
                granularity="step",
            )

    def test_granularity_kwarg_is_rejected_even_when_it_would_have_agreed(self):
        """Presence of the key controls rejection; its value is irrelevant."""
        with pytest.raises(ValidationError, match="granularity is derived"):
            Behavior(
                agent_id="a",
                task_id="t",
                timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
                kind=ActionKind.task_start,
                verb=None,
                step_name="start",
                granularity="task",
            )

    def test_null_granularity_is_also_rejected(self):
        """Key presence triggers rejection even when its value is ``None``."""
        with pytest.raises(ValidationError, match="granularity is derived"):
            Behavior(
                agent_id="a",
                task_id="t",
                timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
                kind=ActionKind.step_model,
                verb=None,
                step_name="llm",
                granularity=None,
            )

    def test_stale_scope_kwarg_fails_loudly(self):
        with pytest.raises(ValidationError, match="scope was retired"):
            Behavior(
                agent_id="a",
                task_id="t",
                timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
                kind=ActionKind.step_model,
                verb=None,
                step_name="llm",
                scope="step",
            )

    def test_error_names_the_replacement(self):
        """The message must be actionable, not just a rejection."""
        with pytest.raises(ValidationError) as exc:
            Behavior(
                agent_id="a", task_id="t", timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
                kind=ActionKind.step_model, verb=None,
                step_name="llm", granularity="step",
            )
        assert "kind" in str(exc.value)
