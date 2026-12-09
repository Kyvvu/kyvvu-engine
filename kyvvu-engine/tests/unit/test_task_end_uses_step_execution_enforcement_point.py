"""A task.end Behavior evaluates against step_execution policies."""
from datetime import datetime, timezone

from kyvvu_engine import PolicyEngine
from kyvvu_engine.schemas import Action, ActionKind, Behavior, EvalContext


def test_task_end_uses_step_execution_enforcement_point():
    """A task.end behavior is evaluated at step_execution."""
    engine = PolicyEngine()
    # Load a step_execution policy that blocks task.end
    engine.load_policies([{
        "id": 1,
        "name": "block-task-end",
        "enforcement_point": "step_execution",
        "rule_type": "field_in_list",
        "params": {"field": "kind", "values": ["task.start"]},
        "severity": "critical",
        "enabled": True,
    }])

    task_end = Behavior(
        agent_id="agent-1", task_id="task-1",
        timestamp=datetime(2026, 1, 1, tzinfo=timezone.utc),
        kind=ActionKind.task_end,
        verb=None, step_name="task_end",
    )
    ctx = EvalContext(agent_id="agent-1", task_id="task-1", environment="production")
    result = engine.evaluate(task_end, ctx)
    # task.end doesn't match "task.start" in the allowed list → violated → block
    assert result.action == Action.block
    assert result.policies[0].violated is True
