# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""HTTP sidecar and policy-file flag normalization."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from .routes import EndTaskRequest, EvaluateRequest, RecordRequest, end_task, evaluate, record


def flag_policy_files(policy_file: list[str] | None) -> str:
    """Join the ``--policy-file`` values given on the command line.

    Args:
        policy_file: Values passed on the command line, possibly none.

    Returns:
        A comma-separated path list in the shape ``KV_POLICY_FILE`` takes, or
        ``""`` when the flag was not given.
    """
    from kyvvu_engine import PATH_LIST_SEPARATOR, split_path_list

    given: list[str] = []
    for value in policy_file or []:
        given.extend(split_path_list(value))
    joined: str = PATH_LIST_SEPARATOR.join(given)
    return joined


__all__ = [
    "flag_policy_files", "EvaluateRequest", "RecordRequest", "EndTaskRequest",
    "evaluate", "record", "end_task",
]


def __getattr__(name: str) -> Any:
    # Keep flag normalization usable without installing the serve extra.
    if name in __all__ and name != "flag_policy_files":
        from . import routes

        return getattr(routes, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
