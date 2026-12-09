# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""The v1 log hash chain, computed by the client.

Each exported step carries ``seq`` and ``hash``. The hash is::

    sha256(json.dumps(
        {"agent_id", "task_id", "seq", "input_data", "previous_hash"?},
        sort_keys=True, separators=(",", ":"),
    ))

``input_data`` is the step's ``input`` as exported (after ``log_payloads``
redaction), with an absent or ``None`` input hashed as ``{}``.
``previous_hash`` is the hash of the previous step of the same
(``agent_id``, ``task_id``) and is left out of the first step's input.
``kind``, ``verb``, ``timestamp``, ``output``, ``properties`` and ``meta`` are
not covered: widening the hash is the 1.1 format change, and so are
signatures. Anyone who can write the stored rows can recompute this chain.

This is the same algorithm the platform used when it computed the chain
itself, so rows stored by earlier releases validate unchanged. The platform imports
:func:`chain_entry_hash` rather than keeping a copy, recomputes every hash a
client sends and refuses a batch that does not extend its stored chain.
"""

from __future__ import annotations

import hashlib
import json
import logging
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal

from kyvvu_engine._ijson import to_ijson

logger = logging.getLogger(__name__)

#: Label of the chain format these functions compute.
CHAIN_VERSION = "v1"


@dataclass(frozen=True, kw_only=True)
class ChainHead:
    """The last link of one (``agent_id``, ``task_id``) chain.

    Attributes:
        seq: ``seq`` of the last chained step; ``0`` before the first.
        hash: That step's hash; ``None`` before the first.
    """

    seq: int = 0
    hash: str | None = None


def chain_entry_hash(
    agent_id: str,
    task_id: str,
    seq: int,
    input_data: Mapping[str, Any] | None,
    previous_hash: str | None = None,
    *,
    ordinal_key: Literal["seq", "step"] = "seq",
) -> str:
    """Return the v1 chain hash of one log entry.

    Args:
        agent_id: The platform's agent identifier (the batch's ``agent_id``).
        task_id: Task identifier.
        seq: The entry's ordinal within its (``agent_id``, ``task_id``) chain.
        input_data: The entry's ``input`` as exported; ``None`` is hashed as
            ``{}``, which is also what an absent input is stored as for
            hashing.
        previous_hash: The previous entry's hash. ``None`` (or empty) for the
            first entry, whose hash input then has no ``previous_hash`` key.
        ordinal_key: The name of the ordinal in the hash input. Always
            ``"seq"`` for a new entry; ``"step"`` only to validate entries the
            platform stored before migration 0054 renamed it.

    Returns:
        64 lowercase hexadecimal characters (SHA-256).
    """
    hash_input: dict[str, Any] = {
        "agent_id": agent_id,
        "task_id": task_id,
        ordinal_key: seq,
        "input_data": input_data if input_data is not None else {},
    }
    if previous_hash:
        hash_input["previous_hash"] = previous_hash
    encoded = json.dumps(hash_input, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def chain_steps(
    agent_id: str,
    task_id: str,
    steps: Sequence[Mapping[str, Any]],
    head: ChainHead | None = None,
) -> tuple[list[dict[str, Any]], ChainHead]:
    """Number and hash exported steps so they extend *head*.

    The steps are wire actions as exported (``build_step_dicts`` output,
    after redaction). Each copy gets ``seq`` = the previous ``seq`` + 1,
    starting at ``head.seq + 1``, so the exported ``seq`` is contiguous over
    exactly the steps exported, whatever the steps carried; a step whose own
    ``seq`` differs is logged, because the producers number their recorded
    steps contiguously and a difference means one was not exported. Each copy
    then gets ``hash`` from :func:`chain_entry_hash`.

    *head* is not changed. Commit the returned head only once the sink has
    accepted the batch: a retry of a batch that was not acknowledged must be
    chained from the same head, or it is a different batch.

    Args:
        agent_id: The platform's agent identifier.
        task_id: Task identifier.
        steps: The wire actions to chain, in order.
        head: The chain so far; ``None`` or ``ChainHead()`` starts a task.

    Returns:
        The chained copies, and the head after the last of them.

    Raises:
        ValueError: If a step's ``input`` is not I-JSON.
    """
    current = head if head is not None else ChainHead()
    seq = current.seq
    previous = current.hash
    chained: list[dict[str, Any]] = []
    for step in steps:
        seq += 1
        sent = step.get("seq")
        if sent is not None and sent != seq:
            logger.warning(
                "chain: task %s step %r recorded as seq %s is exported as seq %d",
                task_id, step.get("step_name"), sent, seq,
            )
        raw_input = step.get("input")
        input_data = to_ijson(raw_input, "input") if raw_input is not None else None
        entry_hash = chain_entry_hash(agent_id, task_id, seq, input_data, previous)
        chained.append({**step, "seq": seq, "hash": entry_hash})
        previous = entry_hash
    return chained, ChainHead(seq=seq, hash=previous)
