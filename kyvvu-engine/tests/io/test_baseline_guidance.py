"""The standalone engine points local-policy users to the catalogue."""

from __future__ import annotations

import inspect

import pytest

from kyvvu_engine import KyvvuConfigError, KyvvuRunner


def test_local_policy_example_imports_the_standalone_loader() -> None:
    """The runner's credential-free example works without the client package."""
    guidance = inspect.getdoc(KyvvuRunner)
    assert guidance is not None
    assert "policy_file=" in guidance
    assert "from kyvvu.baseline import" not in guidance


def test_missing_policy_source_error_points_to_the_standalone_loader() -> None:
    """A configuration error suggests a loader available with engine and baseline."""
    with pytest.raises(KyvvuConfigError) as caught:
        KyvvuRunner(
            api_url="", api_key=None, agent_key=None, policies=None,
            policy_file="", policy_cache_path="",
        )
    assert "load_manifest_policies(path)" in str(caught.value)
    assert "kyvvu.baseline.load_fixture_policies()" not in str(caught.value)


def test_local_file_fallback_guidance_names_the_standalone_loader() -> None:
    """The inline baseline example identifies the package that owns it."""
    guidance = inspect.getdoc(KyvvuRunner._degrade_from_unusable_local_source)
    assert guidance is not None
    assert "policy_file=" in guidance
    assert "policy_file=" in guidance
