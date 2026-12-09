# Contributing

Contributions are welcome as pull requests on the public engine repository, https://github.com/Kyvvu/kyvvu-engine; its CONTRIBUTING.md and CLA.md apply.

## First-party import decisions

Every first-party consumer imports engine symbols from `kyvvu_engine`. This
table records the disposition of each former submodule import. `promote` means
the symbol is in `__all__`; `move` puts consumer-specific code in its consumer;
`replace` uses an existing or newly documented member of a public class.
The template imports have no rows: behavior templates left the engine for the
`kyvvu-templates` distribution, and first-party code imports them from
`kyvvu_templates`.

| Source | Symbol | Decision | Public route or owner |
|---|---|---|---|
| `kyvvu_engine.harness_decision` | `harness_decision` | promote | Shared integration decision contract; `kyvvu_engine.harness_decision`. |
| `kyvvu_engine.offline` | `offline_decision_report` | promote | Shared offline command replay. |
| `kyvvu_engine.offline` | `parse_offline_scenario` | promote | Shared offline command replay. |
| `kyvvu_engine.offline` | `open_offline_task` | promote | Shared offline command replay. |
| `kyvvu_engine.offline` | `make_offline_behavior` | promote | Shared offline command replay. |
| `kyvvu_engine.offline` | `evaluate_offline_step` | promote | Shared offline command replay. |
| `kyvvu_engine.offline` | `OfflineScenario` | promote | Shared offline command replay. |
| `kyvvu_engine.offline` | `OfflineDecision` | promote | Shared offline command replay. |
| kyvvu_engine.aggregation | severity_effect | promote | `kyvvu_engine.severity_effect` |
| kyvvu_engine.engine | PolicyEngine | promote | `kyvvu_engine.PolicyEngine` |
| kyvvu_engine.chain | ChainHead | promote | `kyvvu_engine.ChainHead`, one task's chain head |
| kyvvu_engine.chain | chain_entry_hash | promote | `kyvvu_engine.chain_entry_hash`, the v1 entry hash the platform also verifies with |
| kyvvu_engine.chain | chain_steps | promote | `kyvvu_engine.chain_steps`, numbers and hashes exported steps |
| kyvvu_engine.compat | POLICY_SCHEMA_VERSION | promote | `kyvvu_engine.POLICY_SCHEMA_VERSION`, the policy shape this engine loads |
| kyvvu_engine.compat | ClientUpgradeInfo | promote | `kyvvu_engine.ClientUpgradeInfo` |
| kyvvu_engine.compat | client_headers | promote | `kyvvu_engine.client_headers`, sent on every platform request |
| kyvvu_engine.compat | register_client | promote | `kyvvu_engine.register_client`, how an integration names itself |
| kyvvu_engine.compat | parse_refusal | promote | `kyvvu_engine.parse_refusal`, reads the platform's version refusal |
| kyvvu_engine.compat | upgrade_message | promote | `kyvvu_engine.upgrade_message` |
| kyvvu_engine.compat | warn_upgrade_required | promote | `kyvvu_engine.warn_upgrade_required`, the rate-limited warning |
| kyvvu_engine.errors | PolicyLoadError | promote | `kyvvu_engine.PolicyLoadError` |
| kyvvu_engine.errors | KyvvuClientUpgradeRequired | promote | `kyvvu_engine.KyvvuClientUpgradeRequired` |
| kyvvu_engine.errors | TaskClosedError | promote | `kyvvu_engine.TaskClosedError` |
| kyvvu_engine.errors | TaskStateError | promote | `kyvvu_engine.TaskStateError` |
| kyvvu_engine.errors | AgentBindingError | promote | `kyvvu_engine.AgentBindingError`, the refusal of an agent the runner does not govern |
| kyvvu_engine._decision | blocked_step | promote | `kyvvu_engine.blocked_step` |
| kyvvu_engine._identifiers | check_task_id | promote | `kyvvu_engine.check_task_id`, validates a caller-supplied task id |
| kyvvu_engine._identifiers | check_action_id | promote | `kyvvu_engine.check_action_id`, validates a caller-supplied action id |
| kyvvu_engine._identifiers | check_step_name | promote | `kyvvu_engine.check_step_name`, validates a caller-supplied step name |
| kyvvu_engine._manifest_schema | manifest_schema | promote | `kyvvu_engine.manifest_schema`, a fresh editor-schema snapshot shared by the offline CLI and reference generator; native parsing/loading remain authoritative |
| kyvvu_engine.capture | to_ijson_capture | promote | `kyvvu_engine.to_ijson_capture`, coerces captured values to I-JSON |
| kyvvu_engine.capture | capture_dict | promote | `kyvvu_engine.capture_dict`, coerces captured input or output dictionaries |
| kyvvu_engine.capture | capture_step_name | promote | `kyvvu_engine.capture_step_name`, repairs framework-supplied step names |
| kyvvu_engine.capture | compliant_task_id | promote | `kyvvu_engine.compliant_task_id`, repairs framework-supplied task ids |
| kyvvu_engine.capture | compliant_action_id | promote | `kyvvu_engine.compliant_action_id`, repairs framework-supplied action ids |
| kyvvu_engine.capture | MAX_STRING_LENGTH | promote | `kyvvu_engine.MAX_STRING_LENGTH`, default captured string limit |
| kyvvu_engine.capture | MAX_COLLECTION_ITEMS | promote | `kyvvu_engine.MAX_COLLECTION_ITEMS`, default captured collection limit |
| kyvvu_engine.capture | MAX_DICT_ITEMS | promote | `kyvvu_engine.MAX_DICT_ITEMS`, default captured dictionary limit |
| kyvvu_engine.capture | MAX_RECURSION_DEPTH | promote | `kyvvu_engine.MAX_RECURSION_DEPTH`, default captured nesting limit |
| kyvvu_engine.capture | MAX_REPR_LENGTH | promote | `kyvvu_engine.MAX_REPR_LENGTH`, default captured representation limit |
| kyvvu_engine.io.dispatch | ReportStatus | promote | `kyvvu_engine.ReportStatus` |
| kyvvu_engine.io.exceptions | KyvvuBlockedError | promote | `kyvvu_engine.KyvvuBlockedError` |
| kyvvu_engine.io.exporters | build_exporter_from_settings | promote | `kyvvu_engine.build_exporter_from_settings` |
| kyvvu_engine.io.exporters.http | HttpExporter | promote | `kyvvu_engine.HttpExporter` |
| kyvvu_engine.io.platform | PlatformClient | promote | `kyvvu_engine.PlatformClient`, platform registration and cached identity |
| kyvvu_engine.io.runner | KyvvuRunner | promote | `kyvvu_engine.KyvvuRunner` |
| kyvvu_engine.io.runner | announce_once | replace | `KyvvuRunner.announce_once` shares the runner warning ledger |
| kyvvu_engine.io.settings | AUTO_LOG_LOCATION | promote | `kyvvu_engine.AUTO_LOG_LOCATION` |
| kyvvu_engine.io.settings | KyvvuSettings | promote | `kyvvu_engine.KyvvuSettings` |
| kyvvu_engine.io.settings | parse_ttl | promote | `kyvvu_engine.parse_ttl`, shared registration cache duration parser |
| kyvvu_engine.io.step_builder | build_step_dicts | promote | `kyvvu_engine.build_step_dicts` |
| kyvvu_engine.logging | setup_logging | promote | `kyvvu_engine.setup_logging` |
| kyvvu_engine.manifests | PATH_LIST_SEPARATOR | promote | `kyvvu_engine.PATH_LIST_SEPARATOR` |
| kyvvu_engine.manifests | load_manifest_policies | promote | `kyvvu_engine.load_manifest_policies` |
| kyvvu_engine.manifests | parse_manifest | promote | `kyvvu_engine.parse_manifest` |
| kyvvu_engine.manifests | placeholder_warnings | promote | `kyvvu_engine.placeholder_warnings` |
| kyvvu_engine.manifests | split_path_list | promote | `kyvvu_engine.split_path_list` |
| kyvvu_engine.policy_store | PolicyStore | replace | `PolicyEngine.validate_rule_params` validates regexes too |
| kyvvu_engine.risk | risk_level | move | API assignment service owns its filter; agreement test checks engine parity |
| kyvvu_engine.rules | PolicyRule | promote | `kyvvu_engine.PolicyRule` |
| kyvvu_engine.rules._context | RuleContext | promote | `kyvvu_engine.RuleContext`, the rule callback argument |
| kyvvu_engine.rules._helpers | _get_prop | replace | `RuleView` access in engine; no first-party import remains |
| kyvvu_engine.rules._helpers | _resolve_field | replace | `RuleView` access in engine; no first-party import remains |
| kyvvu_engine.schemas | AAG_TASK_START_VERSION | promote | `kyvvu_engine.AAG_TASK_START_VERSION` |
| kyvvu_engine.schemas | Action | promote | `kyvvu_engine.Action` |
| kyvvu_engine.schemas | ActionKind | promote | `kyvvu_engine.ActionKind` |
| kyvvu_engine.schemas | AgentProfile | promote | `kyvvu_engine.AgentProfile`, public registration details and schema |
| kyvvu_engine.schemas | Behavior | promote | `kyvvu_engine.Behavior` |
| kyvvu_engine.schemas | EvalContext | promote | `kyvvu_engine.EvalContext` |
| kyvvu_engine.schemas | EvalResult | promote | `kyvvu_engine.EvalResult` |
| kyvvu_engine.schemas | PolicyLoadState | promote | `kyvvu_engine.PolicyLoadState` |
| kyvvu_engine.schemas | PolicyResult | promote | `kyvvu_engine.PolicyResult` |
| kyvvu_engine.schemas | PolicySourceKind | promote | `kyvvu_engine.PolicySourceKind` |
| kyvvu_engine.schemas | PolicyStatus | promote | `kyvvu_engine.PolicyStatus` |
| kyvvu_engine.schemas | StaleCause | promote | `kyvvu_engine.StaleCause` |
| kyvvu_engine.schemas | TASK_BOUNDARY_KINDS | promote | `kyvvu_engine.TASK_BOUNDARY_KINDS` |
| kyvvu_engine.schemas | VALID_COMBINATIONS | promote | `kyvvu_engine.VALID_COMBINATIONS` |
| kyvvu_engine.schemas | Verb | promote | `kyvvu_engine.Verb` |
| kyvvu_engine.schemas | valid_verbs_hint | promote | `kyvvu_engine.valid_verbs_hint` |
| kyvvu_engine.serve.app | create_app | replace | `KyvvuRunner.create_app` |
| kyvvu_engine.serve.deps | get_runner | replace | `app.state.kyvvu_runner` on the app returned above |
| kyvvu_engine | engine as engine_module | replace | `PolicyEngine` and its public methods |
