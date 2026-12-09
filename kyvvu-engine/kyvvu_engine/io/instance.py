# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Instance identification for KyvvuRunner.

Each runner instance gets a unique identifier used to distinguish multiple
engine instances running for the same agent (e.g. horizontal scaling) in
logs and usage records. It is fresh at every runner construction and is not a
stable identity: nothing may key state, signing keys or audit continuity on it.
"""
from __future__ import annotations

import secrets
import string
import uuid


def resolve_instance_id(env_value: str | None) -> str:
    """Resolve an instance identifier.

    Args:
        env_value: Value from ``KV_INSTANCE_ID``. When set, a 5-char
            random suffix is appended, so the id differs on every restart.
            When ``None``, a full UUID4 is generated.

    Returns:
        Unique instance identifier string.
    """
    if env_value:
        suffix = ''.join(secrets.choice(string.ascii_lowercase + string.digits) for _ in range(5))
        return f"{env_value}-{suffix}"
    return str(uuid.uuid4())
