# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Report the installed Kyvvu distributions and template resources as JSON.

Run with ``python -m kyvvu_engine.info``.
"""

from __future__ import annotations

import json
import sys
from importlib import metadata


def main() -> None:
    """Print one versioned project probe for the current interpreter."""
    distributions = sorted(
        (
            {"name": name, "version": distribution.version}
            for distribution in metadata.distributions()
            if (name := distribution.metadata["Name"]).lower().startswith("kyvvu")
        ),
        key=lambda item: item["name"].lower(),
    )
    templates = []
    for entry in metadata.entry_points(group="kyvvu.templates"):
        if entry.dist is None:
            raise ValueError(f"Template {entry.name!r} has no declaring distribution")
        templates.append({"name": entry.name, "distribution": entry.dist.name, "path": str(entry.load())})

    print(json.dumps({
        "probe_version": 1,
        "interpreter": sys.executable,
        "distributions": distributions,
        "templates": sorted(templates, key=lambda item: (item["name"], item["distribution"])),
    }))


if __name__ == "__main__":
    main()
