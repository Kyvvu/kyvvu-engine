# The engine contract

What the engine does, what it returns, and what you may rely on when you build
on it. The public interface and its versioning are in section 8.

## 1. What the engine does

The engine governs an AI agent one task at a time. Before the agent acts, it
evaluates the intended behavior against a policy set and the history of the
task so far, and returns a verdict: **allow**, **warn** or **block**. It records
what the agent then does, and sends those records to the sinks you configure.
Behaviors follow the AAG vocabulary of action kinds and verbs, so the same
policy reads a LangChain tool call, a Claude Code hook and a decorated Python
function alike. The engine runs in the agent's own process, or beside it as
`kyvvu-serve`.

## 2. Concepts

- **Agent**: the program being governed, identified by `agent_id`.
- **Task**: one run of an agent, identified by `task_id`, from its
  `task.start` to its `task.end` or `task.error`.
- **Behavior** (`Behavior`): one event in a task. Its `kind` says what it is
  (the `task.*` kinds mark task boundaries, the `step.*` kinds describe what
  the agent does), and a `step.*` carries a `verb`, its `properties`, its
  `input` and, once it has completed, its `output`. A step with no `output`
  is intended rather than done.
- **Evaluation context** (`EvalContext`): the agent identity a behavior is
  evaluated for.
- **Policy**: a rule with parameters and a severity. A policy set is loaded
  whole or not at all.
- **Verdict**: the action evaluation recommends, **allow**, **warn** or
  **block**, with the outcome of each policy behind it.

## 3. Running a governed agent

A governed agent registers with `PlatformClient.register_agent()`, and a
`KyvvuRunner` built from the same settings evaluates its `agent_registration`
policies with `evaluate_registration()`. It opens each task by recording a
`task.start`, has every step evaluated before it acts and recorded after
(`evaluate()`, then `record()`), records a `task.end` and calls `end_task()`
to send the task's records to the configured sinks; from a policy file the same
task runs offline, with the same verdicts. The walkthrough, with tested samples
for the runner and for a `kyvvu-serve` sidecar, is on the
[direct-use guide](https://docs.kyvvu.com/engine/direct-use/).

## 4. Where policies come from

A runner loads its policy set from one source: the platform, a policy file,
an inline list, or the disk cache an earlier platform fetch wrote, with the
platform taking priority. From the platform it fetches the agent's complete set
with `GET /api/v1/policies`, keeps the last good set when a refresh fails, and
loads every set all-or-nothing, raising `PolicyLoadError` on a policy it cannot
load. Precedence, the fetch contract, refresh, the fail mode and the load
states are on the
[engine settings](https://docs.kyvvu.com/engine/settings/#policy-source).

## 5. What evaluation returns

`PolicyEngine` evaluates an intended `Behavior` with an `EvalContext` against
the loaded policy set and the ordered history for that task.
`PolicyEngine.evaluate()` and `explain()` read history without recording
anything; callers record completed steps separately. Each applicable policy
produces a `PolicyResult`, the per-policy outcome: whether it was violated, its
severity and the details of the violation. The configured aggregator combines
those results into a risk score and an **allow**, **warn** or **block** verdict.
The default aggregator takes the highest severity among violations. An invalid
policy set is refused as a whole at load time, and a rule exception counts as a
violation of that policy.

The result is an `EvalResult`:

- `action`: the verdict, `allow`, `warn` or `block`;
- `risk_score`: the normalised violation severity, a finite number from `0.0`
  (no violations) to `1.0`;
- `policies`: one `PolicyResult` per evaluated policy, in evaluation order;
- `action_id`: the identifier a `KyvvuRunner` evaluation used or generated for
  a `step.*` behavior;
- `recorded_seq`: the `seq` of the step when the engine recorded it itself,
  else `None`.

When `KyvvuRunner.evaluate()` blocks a `step.*` behavior, the runner records
the blocked step itself before raising `KyvvuBlockedError`: under the
evaluation's `action_id`, with `meta["kyvvu.eval"]`, inside the same task lock,
in the one shape `kyvvu_engine.blocked_step()` builds (`output.status:
"blocked"`, `output.error`, and `output.decision: "deny"` on a `step.gate`).
`EvalResult.recorded_seq` (on `exc.result`) is the `seq` it was given.
`PolicyEngine.evaluate_and_record()` records a block the same way, and
`kyvvu-serve`'s `/evaluate` returns the `recorded_seq`. **A caller must not
record a blocked step**: a `record()` of that `action_id` is refused as a
duplicate. A blocked step is ordinary rule history (rules opt in to counting
attempts with `count_attempts`). If recording fails, the block still stands and
`recorded_seq` is `None`.

A task boundary (`task.*`) is not given an `action_id` by the runner, and a
blocked one is not recorded by the engine. How a blocked boundary is
represented may change in a 1.x release.

## 6. Guarantees

### 6.1 Determinism

`PolicyEngine`'s verdict and per-policy outcomes are a function of the
`Behavior` being evaluated, including its `timestamp`, the task history, the
ordered policy set and the aggregator (with the agent identity in
`EvalContext`). The same inputs give the same verdict, on any host and at any
time.

Time-based rules such as `working_hours_only` evaluate against the behavior's
`timestamp`, which the client records when it forms the intent. `PolicyEngine`
reads no wall clock, and `EvalContext` has no evaluation-time field. So the
time a policy was checked against is the time the trace already carries, and a
preflight is judged at the time the intent was formed, not when the action
later executes, even when it waits behind a slow human gate. A registration has
no behavior and therefore no evaluation time, and no registration rule reads
one.

To replay a decision, evaluate the recorded behaviors, with their recorded
timestamps, against a `PolicyEngine` loaded with the same policy set: no clock
needs injecting. Construct a `Behavior` once or supply its timestamp
explicitly, since its default timestamp reads the clock at construction.
History and policy changes between calls change the inputs. Custom rule
functions or aggregators that read external state can also break this
guarantee.

The guarantee covers engine evaluation, not the `KyvvuRunner` wrapper. The
runner fetches policies, logs results, and may generate a random `action_id`
for an intended action. It is also a live entrance, so it bounds clock skew
Kerberos-style: `KyvvuRunner.evaluate()` (and `/evaluate` on `kyvvu-serve`,
with 422) refuses a behavior whose `timestamp` is more than
`max_clock_skew_seconds` (`KV_MAX_CLOCK_SKEW_SECONDS`, default 300) from the
host's UTC clock, in either direction. The skew bound applies only there:
`record()`, `restore_task()`, `restore_intent()` and `PolicyEngine` replay
history and accept any recorded time. A replay should compare engine verdicts
and policy outcomes with fixed inputs, not runner-generated identifiers or I/O
effects.

### 6.2 Task lifecycle

A task is opened by recording its `task.start`. `KyvvuRunner` refuses
(`TaskStateError`) every other write (`evaluate`, `record`, `restore_intent`)
into a task whose `task.start` it has not recorded, and a second `task.start`.
A fresh runner rebuilding a task from a history tail that lacks its
`task.start` calls `KyvvuRunner.restore_task()` first. Once a `task.end` or
`task.error` is recorded the task is **closing**: any later write raises
`TaskClosedError`, and only `end_task()` may follow. `PolicyEngine` applies the
same closing rule and refuses a second `task.start`, refuses writes and intent
registration after `end_task()`, but does not require a `task.start` first.

Within one runner (and one `PolicyEngine`), a `task_id` that was ended or
evicted is not reopened, for its most recent 100,000 closed tasks; no claim is
made across processes or beyond that bound, and a `task_id` must still never be
reused. The stale-task sweeper's eviction is local to its runner: it ends the
evicted buffer with a `task.idle` whose `properties.task.reason` is
`"expired"`, which is not a terminal boundary on the wire.

The order of `seq` is per agent, not per task. Several agents logging under one
`task_id` each get their own 1, 2, 3 …, and one task order exists only when one
client logs the whole task. This is a disclosed difference from AAG §3.4,
described in the
[1.0 AAG conformance statement](../docs/AAG-CONFORMANCE.md#conformance-statement-10).

### 6.3 What happens to the events you send

**Before anything is recorded, the engine checks every event.** An event is refused, and nothing is stored, if:
- a payload field (`properties`, `input`, `output`, `meta`) is not I-JSON (RFC 7493);
- its timestamp has no time zone;
- an identifier breaks the identifier grammar;
- its `action_id` was already used in the same task, except to pair an intended step with its own completion;
- it sets a `meta` key starting with `kyvvu.`;
- it writes into a task that is not open.

**The engine records:**
- every event you record;
- every `step.*` it blocks. It records a blocked step itself, under the evaluation's `action_id` (callers must not record it again);
- intended steps that are abandoned when their task ends.

Within one agent and one task, `seq` strictly increases.

**Delivery to sinks is at most once and is observable.** The engine sends recorded events to the sinks you configure (`KV_LOG_LOCATION`) through one bounded queue (`KV_REPORT_QUEUE_SIZE`, default 1000). `KyvvuRunner.report_status()` counts every report as queued, delivered, failed, or dropped because the queue was full. When the process exits, the engine waits up to `KV_REPORT_EXIT_FLUSH_SECONDS` (default 2) for queued reports. Events can therefore fail to reach a sink in three ways:
- the queue is full;
- the sink fails;
- the process ends first.

In each case, either a counter records it or the process has ended. A failed platform batch is not sent again: the report is counted as failed and the engine discards its events.

**What the platform stores, it has acknowledged in full.** For the platform sink, the engine numbers each task's exported events `seq` 1, 2, 3 … with no gaps, and hashes each with the v1 chain: SHA-256 over `agent_id`, `task_id`, `seq`, `input` and the previous hash. The platform:
- recomputes every hash;
- refuses a batch that does not extend the chain it has stored for that task;
- stores the whole batch in one transaction before it answers.

A batch the platform refuses or does not acknowledge is counted as failed. Nothing from it is stored.

**What the v1 chain proves, and what it does not.** It shows that the covered fields of stored events were not edited without the chain being recomputed. It does not cover `kind`, `verb`, `timestamp`, `output`, `properties` or `meta`. It is unsigned, so anyone who can write to the store can recompute it. It cannot show that events were deleted from the end of a task.

**What this means for you.** The engine and the platform together guarantee that a stored record is an event the agent sent, in the order it sent it, with its covered fields unchanged since then. They do not guarantee that every event the agent produced was stored. If you need completeness, monitor `report_status()`, or use a sink that you make durable yourself.

## 7. Threat model and limits

The engine checks an agent's proposed action against policies chosen by its
caller, including rules that inspect the agent's earlier steps. It treats the
action data as untrusted and reports policy violations before the caller
executes the action. The caller must actually submit each action for evaluation
and honor a block; actions the integration does not submit, and side effects it
does not report, are not governed. It also cannot prove that reported input,
output, or history reflects what happened outside the process. Policy authors,
custom rule code, the configured aggregator, and the policy delivery path are
trusted inputs; this library is not a sandbox for malicious policy code.

**Policy sets are unsigned in 1.0.** The engine enforces the policy set it is
delivered without verifying who wrote it. A TLS-inspecting proxy, a compromised
edge, or anyone who can write the on-disk policy cache can change the enforced
set undetected.

## 8. Stability and versioning

What the 1.0 interface promises, and what a 1.x release may add, is the
[interface stability and versioning policy](https://docs.kyvvu.com/reference/stability),
maintained in `docs/reference/stability.md`.

The [policy conformance suite](../docs/reference/policy-conformance.md) makes
individual policy decisions executable as versioned YAML cases. Run it from an
installed engine with `python -m kyvvu_engine.conformance DIRECTORY`.
