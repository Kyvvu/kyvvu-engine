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

**Delivery to sinks is at most once and is observable.** The engine sends recorded events to the sinks you configure (`KV_LOG_LOCATION`, `KV_INCIDENT_LOCATION`) through one bounded queue (`KV_REPORT_QUEUE_SIZE`, default 1000). `KyvvuRunner.report_status()` counts every report as queued, delivered, failed, or dropped because the queue was full. When the process exits, the engine waits up to `KV_REPORT_EXIT_FLUSH_SECONDS` (default 2) for queued reports. Events can therefore fail to reach a sink in three ways:
- the queue is full;
- the sink fails;
- the process ends first.

In each case, either a counter records it or the process has ended. `[verify: whether a failed platform batch is sent again]`

**What the platform stores, it has acknowledged in full.** For the platform sink, the engine numbers each task's exported events `seq` 1, 2, 3 … with no gaps, and hashes each with the v1 chain: SHA-256 over `agent_id`, `task_id`, `seq`, `input` and the previous hash. The platform:
- recomputes every hash;
- refuses a batch that does not extend the chain it has stored for that task;
- stores the whole batch in one transaction before it answers.

A batch the platform refuses or does not acknowledge is counted as failed. Nothing from it is stored.

**What the v1 chain proves, and what it does not.** It shows that the covered fields of stored events were not edited without the chain being recomputed. It does not cover `kind`, `verb`, `timestamp`, `output`, `properties` or `meta`. It is unsigned, so anyone who can write to the store can recompute it. It cannot show that events were deleted from the end of a task. Signed, client-side chains are planned for 1.1.

**What this means for you.** The engine and the platform together guarantee that a stored record is an event the agent sent, in the order it sent it, with its covered fields unchanged since then. They do not guarantee that every event the agent produced was stored. If you need completeness, monitor `report_status()`, or use a sink that you make durable yourself.
