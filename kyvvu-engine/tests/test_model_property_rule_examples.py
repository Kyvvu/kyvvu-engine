"""Published rule examples use the current model property vocabulary."""

from kyvvu_engine.rules import PolicyRule


def test_usage_budget_example_does_not_read_a_model_mapping() -> None:
    example = PolicyRule.get_all_rules()["usage_budget"]["example_params"]
    assert example["kind"] == "step.model"
    path = example["property_path"]
    assert isinstance(path, str) and path
    assert not path.startswith(("model.", "properties.model."))


def test_conditional_successor_example_uses_a_full_resource_target_path() -> None:
    example = PolicyRule.get_all_rules()["conditional_successor_required"]["example_params"]
    assert example["trigger_kinds"] == ["step.resource"]
    assert example["trigger_condition"] == {
        "field": "properties.target.trust", "op": "equals", "value": "external",
    }
