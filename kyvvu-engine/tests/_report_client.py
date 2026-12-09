# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Build a platform reporting client for exporter tests."""

from __future__ import annotations

from io import BytesIO

from kyvvu_engine.io.platform import PlatformClient
from kyvvu_engine.io.settings import KyvvuSettings


class AcceptedResponse(BytesIO):
    status = 201


def report_client(
    url: str, api_key: str = "k", *, instance_id: str | None = None, timeout: int = 10,
) -> PlatformClient:
    base = url.split("/api/v1/")[0]
    return PlatformClient(KyvvuSettings(
        api_url=base, api_key=api_key, agent_key="report-test",
        instance_id=instance_id, http_timeout_seconds=timeout,
    ))
