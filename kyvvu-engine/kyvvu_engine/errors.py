# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Errors raised below the I/O layer: policy load and task lifecycle.

Kept in a module of its own, below everything else in the package, so the
manifest parser, the engine, the runner and the decorator integration can all raise and catch
them without importing each other. ``KyvvuConfigError`` and its subclasses
are re-exported from ``kyvvu_engine.io.exceptions``.
"""
from __future__ import annotations

from kyvvu_engine.compat import ClientUpgradeInfo


class PolicyLoadError(ValueError):
    """A policy, or a manifest of policies, was refused at load time.

    Raised for a policy whose ``params`` do not match its rule's
    ``params_schema`` (a required key missing, a key the rule does not know,
    a value of the wrong type), and for the retired ``scope`` key. It is raised
    on **every** load path - ``PolicyEngine.load_policies``, manifest parsing,
    the API manifest validator's assignment check and the decorator integration's ``policy_file``
    - and never degraded to a cached or partial policy set: a configuration
    that loads fewer policies than it names enforces less than it claims.

    Subclasses :class:`ValueError` so a caller that already guarded manifest
    loading with ``except ValueError`` keeps working.

    Attributes:
        errors: One message per problem found, each naming the policy, the
            rule and the offending key. Loading collects every problem before
            raising, so an author fixes the file once rather than once per run.
    """

    def __init__(self, message: str, errors: list[str] | None = None) -> None:
        """Keep the overall failure message and its individual validation errors."""
        super().__init__(message)
        self.errors = list(errors or [])


class KyvvuClientUpgradeRequired(PolicyLoadError):
    """The platform refused this client as too old to serve.

    Raised when the policy fetch (or registration) answers ``426`` with
    ``code: client_upgrade_required``. A :class:`PolicyLoadError`, because it
    is one: the platform's current set cannot be loaded by this client. That
    puts it under the single policy-load tolerance point -- a runner that already holds
    a validated set (in memory, or in its on-disk cache) keeps enforcing it,
    reported as ``stale_cache`` with ``stale_cause=client_upgrade_required``;
    only a cold start with nothing to fall back on reaches the caller.

    The message is the one line a person needs, never a list of param errors.

    Attributes:
        info: What the platform said, as a
            :class:`~kyvvu_engine.compat.ClientUpgradeInfo`.
    """

    def __init__(self, message: str, info: ClientUpgradeInfo) -> None:
        """Attach the platform's compatibility requirements to the refusal."""
        super().__init__(message, errors=[message])
        self.info = info


class KyvvuConfigError(Exception):
    """Raised when KyvvuRunner is misconfigured (e.g. missing API key when needed)."""


class AgentBindingError(KyvvuConfigError):
    """Raised when a caller uses an engine or runner bound to another agent."""


class TaskStateError(KyvvuConfigError):
    """Raised when a write does not fit the task lifecycle.

    A task is opened by recording its ``task.start``. A ``KyvvuRunner``
    refuses any other write (``evaluate``, ``record``, ``restore_intent``)
    into a task it has not opened, and refuses a second ``task.start`` for a
    task it has already opened. :class:`TaskClosedError` is the subclass for a
    write into a task that is closing or closed.
    """


class TaskClosedError(TaskStateError):
    """Raised when a write names a task that is closing or closed.

    A task is *closing* once its ``task.end`` or ``task.error`` is recorded:
    only ``end_task()``, which finishes cleanup, may follow. It is *closed* by
    ``end_task()``, or evicted by the stale-task sweeper. Within one runner
    (or ``PolicyEngine``) a closed ``task_id`` is not reopened, for its most
    recent 100,000 closed tasks: a second record under the same identifier
    would restart ``seq`` and be indistinguishable from the first. Older ids
    may be forgotten, and nothing is claimed across processes; a ``task_id``
    must still never be reused.
    """
