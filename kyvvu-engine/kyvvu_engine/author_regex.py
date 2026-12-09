# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Compile policy-author patterns with linear-time matching and DOTALL."""

from __future__ import annotations

from functools import lru_cache
from typing import Any

import re2

_OPTIONS = re2.Options()
_OPTIONS.dot_nl = True


@lru_cache(maxsize=4096)
def compile_author_regex(pattern: str) -> Any:
    """Compile an immutable policy pattern once, with a bounded resident cache.

    Invalid patterns are not cached by ``lru_cache``; callers keep their
    existing validation and fallback behavior.
    """
    return re2.compile(pattern, options=_OPTIONS)
