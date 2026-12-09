"""B.1: RuleContext has no db attribute."""
from kyvvu_engine.rules._context import RuleContext


def test_rule_context_has_no_db_attribute():
    ctx = RuleContext(enforcement_point="step_execution")
    assert not hasattr(ctx, "db")
