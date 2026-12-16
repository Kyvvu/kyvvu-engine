"""The engine's top-level exports are its documented, stable Python interface."""

from __future__ import annotations

import inspect
import re
from pathlib import Path

import pytest

import kyvvu_engine

_REPO_ROOT = Path(__file__).resolve().parents[2]

# Names already published at the engine root before first-party imports are
# triaged. Existing exports remain public across the hard cut.
PUBLISHED_PUBLIC_NAMES = {
    "__version__",
    "ActionKind",
    "KyvvuBlockedError",
    "KyvvuConfigError",
    "KyvvuRunner",
    "KyvvuSettings",
    "PolicyEngine",
    "PolicyLoadError",
    "PolicyLoadReport",
    "PolicyLoadState",
    "PolicyRule",
    "PolicySourceKind",
    "PolicyStatus",
    "RegistrationView",
    "RuleView",
    "TASK_BOUNDARY_KINDS",
    "UnresolvedPath",
    "aggregate_max",
    "aggregate_mean",
    "aggregate_weighted_sum",
    "setup_logging",
    "severity_effect",
}

# The agreed frozen surface. Shared wire types, manifest helpers, diagnostics,
# and exporters are promoted. decorator integration/API-only helpers and private rule accessors
# are moved or replaced and are absent from this snapshot. So are the template
# names: behavior templates are the kyvvu-templates distribution, and
# the engine keeps no re-export of them.
EXPECTED_PUBLIC_NAMES = {
    "harness_decision",
    "OfflineDecision",
    "OfflineScenario",
    "evaluate_offline_step",
    "make_offline_behavior",
    "open_offline_task",
    "parse_offline_scenario",
    "offline_decision_report",

    "__version__",
    "AAG_TASK_START_VERSION",
    "AUTO_LOG_LOCATION",
    "Action",
    "ActionKind",
    "AgentProfile",
    "Behavior",
    "EvalContext",
    "EvalResult",
    "HttpExporter",
    "KyvvuBlockedError",
    "KyvvuConfigError",
    "KyvvuRunner",
    "KyvvuSettings",
    "PlatformClient",
    "PATH_LIST_SEPARATOR",
    "PolicyEngine",
    "PolicyLoadError",
    "PolicyLoadReport",
    "PolicyLoadState",
    "PolicyResult",
    "PolicyRule",
    "PolicySourceKind",
    "PolicyStatus",
    "RegistrationView",
    "ReportStatus",
    "RuleContext",
    "RuleView",
    "TASK_BOUNDARY_KINDS",
    "UnresolvedPath",
    "VALID_COMBINATIONS",
    "Verb",
    "aggregate_max",
    "aggregate_mean",
    "aggregate_weighted_sum",
    "build_exporter_from_settings",
    "build_step_dicts",
    "load_manifest_policies",
    "manifest_schema",
    "parse_manifest",
    "parse_ttl",
    "placeholder_warnings",
    "setup_logging",
    "severity_effect",
    "split_path_list",
    "valid_verbs_hint",
    # Round 3: the lifecycle errors and the blocked-step builder (D1).
    "TaskClosedError",
    "TaskStateError",
    "blocked_step",
    # served-agent binding: kyvvu-claude denies on a served-agent refusal instead of allowing.
    "AgentBindingError",
    # client compatibility: the client announces itself and understands a version refusal.
    "POLICY_SCHEMA_VERSION",
    "ClientUpgradeInfo",
    "KyvvuClientUpgradeRequired",
    "StaleCause",
    "client_headers",
    "register_client",
    "parse_refusal",
    "upgrade_message",
    "warn_upgrade_required",
    # client-side hashing: the client computes the v1 log hash chain; the API imports it.
    "ChainHead",
    "chain_entry_hash",
    "chain_steps",
    # Regression: value capture and identifier repair belong to the engine.
    "MAX_STRING_LENGTH",
    "MAX_COLLECTION_ITEMS",
    "MAX_DICT_ITEMS",
    "MAX_RECURSION_DEPTH",
    "MAX_REPR_LENGTH",
    "to_ijson_capture",
    "capture_dict",
    "capture_step_name",
    "compliant_task_id",
    "compliant_action_id",
    "check_task_id",
    "check_action_id",
    "check_step_name",
}

# Each tuple is one distinct import to triage, even when several come from the
# same submodule. Keep this inventory after those imports are rewritten. The
# template imports are not in it: they left the engine with the template system
# So first-party code imports them from kyvvu_templates instead.
FIRST_PARTY_ENGINE_IMPORTS = {
    "aggregation": ("severity_effect",),
    "engine": ("PolicyEngine",),
    "errors": ("PolicyLoadError",),
    "io.dispatch": ("ReportStatus",),
    "io.exceptions": ("KyvvuBlockedError",),
    "io.exporters": ("build_exporter_from_settings",),
    "io.exporters.http": ("HttpExporter",),
    "io.runner": ("KyvvuRunner", "announce_once"),
    "io.settings": ("AUTO_LOG_LOCATION", "KyvvuSettings"),
    "logging": ("setup_logging",),
    "manifests": (
        "PATH_LIST_SEPARATOR", "load_manifest_policies", "parse_manifest",
        "placeholder_warnings", "split_path_list",
    ),
    "policy_store": ("PolicyStore",),
    "risk": ("risk_level",),
    "rules": ("PolicyRule",),
    "rules._helpers": ("_get_prop", "_resolve_field"),
    "schemas": (
        "AAG_TASK_START_VERSION", "Action", "ActionKind", "Behavior", "EvalContext",
        "EvalResult", "PolicyLoadState", "PolicyResult", "PolicySourceKind",
        "PolicyStatus", "TASK_BOUNDARY_KINDS", "VALID_COMBINATIONS", "Verb",
        "valid_verbs_hint",
    ),
    "serve.app": ("create_app",),
    "serve.deps": ("get_runner",),
}


def _parse_import_decisions(markdown: str) -> list[tuple[str, str, str]]:
    """Read one source, one symbol and one decision from each Markdown table row."""
    decisions = []
    for line in markdown.splitlines():
        if not line.lstrip().startswith("|"):
            continue
        cells = [cell.strip().strip("`").strip() for cell in line.strip().strip("|").split("|")]
        if len(cells) >= 3 and cells[2].lower() in {"promote", "move", "replace"}:
            source, symbol, decision = cells[:3]
        elif len(cells) >= 2 and cells[1].lower() in {"promote", "move", "replace"}:
            from_import = re.fullmatch(
                r"from\s+(kyvvu_engine(?:\.[A-Za-z_]\w*)*)\s+import\s+([A-Za-z_]\w*(?:\s+as\s+[A-Za-z_]\w*)?)",
                cells[0],
            )
            if from_import:
                source, symbol = from_import.groups()
            else:
                source, _, symbol = cells[0].rpartition(".")
            decision = cells[1]
        else:
            continue
        if source.startswith("kyvvu_engine") and symbol:
            decisions.append((source, symbol, decision.lower()))
    return decisions


def _recorded_import_decisions() -> list[tuple[str, str, str]]:
    contributing = (_REPO_ROOT / "kyvvu-engine" / "CONTRIBUTING.md").read_text(encoding="utf-8")
    return _parse_import_decisions(contributing)


def _disposition_export_errors(
    rows: list[tuple[str, str, str]], exports: set[str]
) -> list[str]:
    promoted = {symbol for _, symbol, decision in rows if decision == "promote"}
    errors = []
    for source, symbol, decision in rows:
        if decision == "promote" and symbol not in exports:
            errors.append(f"{source}.{symbol} is marked promote but is absent from __all__")
        if decision in {"move", "replace"} and symbol in exports and symbol not in PUBLISHED_PUBLIC_NAMES:
            errors.append(f"{source}.{symbol} is marked {decision} but remains newly exported")
    for symbol in sorted(exports - PUBLISHED_PUBLIC_NAMES - promoted):
        errors.append(f"{symbol} is newly exported without a promote decision")
    return errors


def test_engine_all_matches_the_frozen_public_symbol_snapshot() -> None:
    names = kyvvu_engine.__all__
    assert len(names) == len(set(names)), "__all__ must not contain duplicates"
    assert set(names) == EXPECTED_PUBLIC_NAMES


def test_every_public_symbol_resolves_and_public_callables_have_docstrings() -> None:
    for name in kyvvu_engine.__all__:
        assert hasattr(kyvvu_engine, name), f"{name} must resolve from kyvvu_engine"
        symbol = getattr(kyvvu_engine, name)
        if inspect.isclass(symbol) or inspect.isfunction(symbol):
            assert isinstance(symbol.__doc__, str) and symbol.__doc__.strip(), (
                f"{name} is public and needs its own docstring"
            )


def test_engine_entry_point_teaches_the_top_level_import_contract() -> None:
    docstring = kyvvu_engine.__doc__ or ""
    assert "kyvvu_engine" in docstring and "__all__" in docstring
    assert re.search(r"\bpublic\b", docstring, re.IGNORECASE)
    assert not re.search(r"(?m)^\s*(?:from|import)\s+kyvvu_engine\.[\w.]+", docstring)


def test_contributing_guide_records_a_disposition_for_each_first_party_engine_import() -> None:
    rows = _recorded_import_decisions()
    decisions = {(source, symbol): decision for source, symbol, decision in rows}
    assert len(decisions) == len(rows), "each imported symbol needs one decision row"
    required = {
        (f"kyvvu_engine.{module}", symbol)
        for module, symbols in FIRST_PARTY_ENGINE_IMPORTS.items()
        for symbol in symbols
    }
    missing = sorted(required - decisions.keys())
    assert not missing, f"kyvvu-engine/CONTRIBUTING.md needs one decision row per imported symbol: {missing}"
    assert ("kyvvu_engine", "engine as engine_module") in decisions, (
        "the engine module alias imported from the root needs a decision row"
    )


def test_import_dispositions_agree_with_the_public_export_set() -> None:
    errors = _disposition_export_errors(_recorded_import_decisions(), set(kyvvu_engine.__all__))
    assert not errors, "\n".join(errors)


def test_import_decision_table_requires_one_symbol_per_row() -> None:
    grouped = "| kyvvu_engine.schemas | Action, Behavior | promote |"
    rows = _parse_import_decisions(grouped)
    assert ("kyvvu_engine.schemas", "Action", "promote") not in rows
    assert ("kyvvu_engine.schemas", "Behavior", "promote") not in rows


def test_import_disposition_check_rejects_undocumented_or_mislabeled_exports() -> None:
    new_exports = PUBLISHED_PUBLIC_NAMES | {"Behavior"}
    assert _disposition_export_errors([], new_exports)
    assert _disposition_export_errors([("kyvvu_engine.schemas", "Behavior", "move")], new_exports)
    assert _disposition_export_errors([("kyvvu_engine.schemas", "Behavior", "replace")], new_exports)
    assert _disposition_export_errors([("kyvvu_engine.schemas", "Behavior", "promote")], PUBLISHED_PUBLIC_NAMES)
    assert _disposition_export_errors([("kyvvu_engine.schemas", "Behavior", "promote")], new_exports) == []


@pytest.mark.monorepo
def test_stability_contract_is_published_separately_from_internal_guarantees() -> None:
    stability = (_REPO_ROOT / "docs/reference/stability.md").read_text(encoding="utf-8")
    assert "# Interface stability and versioning" in stability
    assert "## Policy rule contract" in stability
    assert "## What a 1.x release may add" in stability
    assert "First-party import decisions" not in stability
    assert "Threat model" not in stability
    assert "reference/stability.md" in (_REPO_ROOT / "docs/SUMMARY.md").read_text(encoding="utf-8")
    internal = (_REPO_ROOT / "kyvvu-engine/ENGINE-GUARANTEES.md").read_text(encoding="utf-8")
    assert "## Interface stability and versioning" not in internal
    assert "https://docs.kyvvu.com/reference/stability" in internal
    assert _recorded_import_decisions(), "internal import decision register must remain available"


def test_runner_proxy_dispatcher_is_not_an_engine_export() -> None:
    """The engine exposes no ``dispatch_runner_operation`` helper.

    A caller drives a runner only through the session server's routes, never
    through a Python dispatcher on the engine itself, so the engine neither
    names the attribute nor lists it among its documented exports.
    """
    assert not hasattr(kyvvu_engine, "dispatch_runner_operation"), (
        "kyvvu_engine must not expose dispatch_runner_operation"
    )
    assert "dispatch_runner_operation" not in kyvvu_engine.__all__


def test_runner_proxy_serve_module_cannot_be_imported() -> None:
    """The ``kyvvu_engine.serve.runner_api`` module no longer exists.

    The ``/v1/runner/*`` proxy it defined had no caller once the session server
    settled on the plain behavior routes, so importing it must fail rather
    than silently keep a parallel, drifting API alive.
    """
    import importlib

    try:
        importlib.import_module("kyvvu_engine.serve.runner_api")
    except ModuleNotFoundError:
        return
    raise AssertionError(
        "kyvvu_engine.serve.runner_api must be gone: the /v1/runner proxy has no caller"
    )


# History replay let a caller rebuild a runner's rule history from a journal it
# kept on disk. No caller keeps such a journal any more: the long-lived runner
# owns history, and a lost runner is not rebuilt. These names would otherwise
# stay documented, stable surface with nothing to keep them honest.
_RETIRED_REPLAY_METHODS = (
    ("KyvvuRunner", "prepare_history_replay"),
    ("KyvvuRunner", "replay_history"),
    ("PolicyEngine", "reset_history_for_replay"),
    ("PolicyEngine", "replay_history"),
)


def test_runner_and_engine_offer_no_history_replay_methods() -> None:
    """Neither public class lets a caller replay or reset a task's history."""
    present = [
        f"{owner}.{method}"
        for owner, method in _RETIRED_REPLAY_METHODS
        if hasattr(getattr(kyvvu_engine, owner), method)
    ]
    assert not present, f"history replay is not part of the engine's public API: {present}"


@pytest.mark.monorepo
def test_generated_engine_reference_documents_no_history_replay_methods() -> None:
    """The published engine reference does not advertise history replay."""
    reference = (
        _REPO_ROOT / "docs-site" / "content" / "reference" / "generated" / "kyvvu_engine.md"
    ).read_text(encoding="utf-8")
    documented = [
        f"{owner}.{method}"
        for owner, method in _RETIRED_REPLAY_METHODS
        if f"{owner}.{method}" in reference
    ]
    assert not documented, f"the engine reference still documents: {documented}"
