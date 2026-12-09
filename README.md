<p align="center">
  <img src="https://raw.githubusercontent.com/Kyvvu/kyvvu-engine/main/docs/assets/kyvvu-logo.png" alt="Kyvvu" width="96">
</p>

# kyvvu-engine

The standalone Kyvvu policy engine, conformance cases and command-line tools.

```sh
pip install kyvvu-engine kyvvu-cli
```

## Try it locally

Run the built-in policy scenarios with no account or API key:

```bash
uv tool install kyvvu-cli --with kyvvu
kyvvu try
```

Find decorators, framework adapters and harness integrations in
[kyvvu-integrations](https://github.com/Kyvvu/kyvvu-integrations).

Write a manifest. This is the same format the manifests in [`Kyvvu/manifests`](https://github.com/Kyvvu/manifests) are written in, so anything there runs locally too:

```yaml
# my-policies.yaml
name: My first policy set
version: "1.0.0"
policies:
  - name: Code execution requires a preceding gate
    rule_type: step_requires_gate
    params:
      target_kinds: ["step.exec"]
    severity: critical
    enforcement_point: step_execution
```

Point a runner at it and evaluate:

```python
from kyvvu_engine import KyvvuBlockedError, KyvvuRunner
from kyvvu_engine import Behavior, EvalContext, ActionKind

runner = KyvvuRunner(policy_file="my-policies.yaml", log_location="none")

# Load now, and check what is actually being enforced before trusting any
# verdict. Policies otherwise load lazily on the first evaluate(), so a
# load_report() read before that reports `unavailable` — nothing has been
# asked to load yet.
status = runner.ensure_policies()
print(status.load_state.value, status.policies_offered, status.policy_count)
# enforcing 1 1

ctx = EvalContext(
    agent_id="local-agent",
    task_id="task-1",
    # Declare the agent's tools. Not needed by the policy above, but the
    # OWASP set's allowlist policy reads this field (NOT the agent payload's
    # declared_tools) and fails closed: leave it unset there and every
    # step.resource / step.exec / step.credential blocks on "Tool calls must
    # be in the declared allowlist".
    agent_allowed_tools=["run_script"],
)

# A task is opened by recording its task.start; every other write needs it.
runner.record(Behavior(
    agent_id="local-agent",
    task_id="task-1",
    kind=ActionKind.task_start,
    step_name="task.start",
))

intended = Behavior(
    agent_id="local-agent",
    task_id="task-1",
    kind=ActionKind.step_exec,
    step_name="run_script",
    input={"code": "rm -rf /"},
)

try:
    runner.evaluate(intended, ctx)
except KyvvuBlockedError as exc:
    print(exc)          # Step 'run_script' blocked (risk_score=1.00): …
    # The runner has already recorded the blocked step (exc.result.recorded_seq);
    # do not record it again.
```

The three repositories work together: `kyvvu-engine` contains the engine and CLI; `kyvvu-integrations` contains integrations and templates; the hosted platform is developed separately. Integrations depend on the engine; the engine does not depend on integrations.

Documentation: https://docs.kyvvu.com.

This repository is a released copy. Open a PR here; maintainers review and incorporate accepted changes into the next release. See CONTRIBUTING.md.

## Licence

Licensed under the [Apache License 2.0](LICENSE).
