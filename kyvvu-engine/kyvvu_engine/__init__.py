# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""kyvvu-engine — standalone policy evaluation engine for AI governance.

The public Python interface is exactly ``kyvvu_engine.__all__``. Import its
symbols from the top level, for example::

    from kyvvu_engine import PolicyEngine, Behavior, EvalContext

Submodules are internal implementation details. Behavior templates are not
part of the engine: they are the ``kyvvu-templates`` distribution, imported as
``kyvvu_templates``.

Interface stability
-------------------
See the `stability policy <https://docs.kyvvu.com/reference/stability>`_ for
public interface versioning and the policy rule contract.
"""

from kyvvu_engine.__version__ import __version__
from kyvvu_engine._decision import blocked_step
from kyvvu_engine._identifiers import check_action_id, check_step_name, check_task_id
from kyvvu_engine._manifest_schema import manifest_schema
from kyvvu_engine.aggregation import (
    aggregate_max,
    aggregate_mean,
    aggregate_weighted_sum,
    severity_effect,
)
from kyvvu_engine.capture import (
    MAX_COLLECTION_ITEMS,
    MAX_DICT_ITEMS,
    MAX_RECURSION_DEPTH,
    MAX_REPR_LENGTH,
    MAX_STRING_LENGTH,
    capture_dict,
    capture_step_name,
    compliant_action_id,
    compliant_task_id,
    to_ijson_capture,
)
from kyvvu_engine.chain import ChainHead, chain_entry_hash, chain_steps
from kyvvu_engine.compat import (
    POLICY_SCHEMA_VERSION,
    ClientUpgradeInfo,
    client_headers,
    parse_refusal,
    register_client,
    upgrade_message,
    warn_upgrade_required,
)
from kyvvu_engine.engine import PolicyEngine, UnresolvedPath
from kyvvu_engine.errors import KyvvuClientUpgradeRequired, PolicyLoadError
from kyvvu_engine.harness_decision import harness_decision
from kyvvu_engine.io.dispatch import ReportStatus
from kyvvu_engine.io.exceptions import (
    AgentBindingError,
    KyvvuBlockedError,
    KyvvuConfigError,
    TaskClosedError,
    TaskStateError,
)
from kyvvu_engine.io.exporters import build_exporter_from_settings
from kyvvu_engine.io.exporters.http import HttpExporter
from kyvvu_engine.io.platform import PlatformClient
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import AUTO_LOG_LOCATION, KyvvuSettings, parse_ttl
from kyvvu_engine.io.step_builder import build_step_dicts
from kyvvu_engine.logging import setup_logging
from kyvvu_engine.manifests import (
    PATH_LIST_SEPARATOR,
    load_manifest_policies,
    parse_manifest,
    placeholder_warnings,
    split_path_list,
)
from kyvvu_engine.offline import (
    OfflineDecision,
    OfflineScenario,
    evaluate_offline_step,
    make_offline_behavior,
    offline_decision_report,
    open_offline_task,
    parse_offline_scenario,
)
from kyvvu_engine.rules._context import RuleContext
from kyvvu_engine.rules._registry import PolicyRule
from kyvvu_engine.schemas import (
    AAG_TASK_START_VERSION,
    TASK_BOUNDARY_KINDS,
    VALID_COMBINATIONS,
    Action,
    ActionKind,
    AgentProfile,
    Behavior,
    EvalContext,
    EvalResult,
    PolicyLoadReport,
    PolicyLoadState,
    PolicyResult,
    PolicySourceKind,
    PolicyStatus,
    StaleCause,
    Verb,
    valid_verbs_hint,
)
from kyvvu_engine.views import RegistrationView, RuleView

__all__ = [
    "OfflineDecision",
    "OfflineScenario",
    "evaluate_offline_step",
    "make_offline_behavior",
    "open_offline_task",
    "parse_offline_scenario",
    "offline_decision_report",

    "PolicyEngine",
    "to_ijson_capture",
    "capture_dict",
    "capture_step_name",
    "compliant_task_id",
    "compliant_action_id",
    "MAX_STRING_LENGTH",
    "MAX_COLLECTION_ITEMS",
    "MAX_DICT_ITEMS",
    "MAX_RECURSION_DEPTH",
    "MAX_REPR_LENGTH",
    "check_task_id",
    "check_action_id",
    "check_step_name",
    "UnresolvedPath",
    "KyvvuRunner",
    "PlatformClient",
    "KyvvuSettings",
    "parse_ttl",
    "KyvvuBlockedError",
    "KyvvuConfigError",
    "TaskClosedError",
    "TaskStateError",
    "AgentBindingError",
    "PolicyLoadError",
    "KyvvuClientUpgradeRequired",
    "ClientUpgradeInfo",
    "POLICY_SCHEMA_VERSION",
    "StaleCause",
    "client_headers",
    "register_client",
    "parse_refusal",
    "upgrade_message",
    "warn_upgrade_required",
    "AAG_TASK_START_VERSION",
    "AUTO_LOG_LOCATION",
    "Action",
    "AgentProfile",
    "PolicyRule",
    "Behavior",
    "EvalContext",
    "EvalResult",
    "HttpExporter",
    "PATH_LIST_SEPARATOR",
    "PolicyResult",
    "ReportStatus",
    "RuleContext",
    "VALID_COMBINATIONS",
    "Verb",
    "RuleView",
    "RegistrationView",
    "PolicyStatus",
    "PolicyLoadState",
    "PolicyLoadReport",
    "PolicySourceKind",
    "ActionKind",
    "TASK_BOUNDARY_KINDS",
    "aggregate_max",
    "aggregate_mean",
    "aggregate_weighted_sum",
    "severity_effect",
    "build_exporter_from_settings",
    "blocked_step",
    "harness_decision",
    "ChainHead",
    "chain_entry_hash",
    "chain_steps",
    "build_step_dicts",
    "load_manifest_policies",
    "manifest_schema",
    "parse_manifest",
    "placeholder_warnings",
    "setup_logging",
    "split_path_list",
    "valid_verbs_hint",
    "__version__",
]
