# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""kyvvu_engine.rules — policy rule registry and all built-in rule functions.

Importing this package registers all built-in rules into ``PolicyRule._registry``
as a side-effect. The registry is a module-level singleton shared across all
engine instances.

Public exports
--------------
``PolicyRule``
    Registry and decorator factory — use to look up or add rules.
``RuleContext``
    Context object passed to every rule evaluation function.

Internal helpers and individual rule modules are importable but not part of
the stable public interface.
"""
# Import all rule modules to trigger @PolicyRule.register() side-effects.
import kyvvu_engine.rules.classification  # noqa: F401
import kyvvu_engine.rules.content  # noqa: F401
import kyvvu_engine.rules.count  # noqa: F401
import kyvvu_engine.rules.field  # noqa: F401
import kyvvu_engine.rules.flow  # noqa: F401
import kyvvu_engine.rules.path  # noqa: F401
from kyvvu_engine.rules._context import RuleContext
from kyvvu_engine.rules._registry import PolicyRule

__all__ = [
    "PolicyRule",
    "RuleContext",
]
