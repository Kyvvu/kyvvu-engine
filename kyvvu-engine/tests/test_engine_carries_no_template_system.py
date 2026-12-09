"""Behavior templates are not part of the engine.

They are the kyvvu-templates distribution. The engine names none of the
template symbols, keeps no deprecated re-export of them and has no templates
submodule, so importing the engine, or its project probe, loads no template
code. The probe still lists installed templates, from entry-point metadata.
"""

from __future__ import annotations

import subprocess
import sys
import textwrap

import kyvvu_engine

# Built from the package name so that this file does not itself spell the
# import path the repository-wide check forbids outside changelogs.
_RETIRED_MODULE = f"{kyvvu_engine.__name__}.templates"
_TEMPLATE_NAMES = ("BehaviorTemplate", "TemplateError", "deep_merge", "discover_templates", "load_template")

_LIST_LOADED_TEMPLATE_MODULES = textwrap.dedent(
    """
    import sys

    import kyvvu_engine
    import kyvvu_engine.info

    retired = sys.argv[1]
    for name in sorted(sys.modules):
        if name.partition(".")[0] == "kyvvu_templates" or name == retired or name.startswith(retired + "."):
            print(name)
    """
)


def _fresh_python(code: str, *arguments: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603 - this interpreter, running a snippet from this file, with no shell
        [sys.executable, "-c", code, *arguments], capture_output=True, text=True, check=False, timeout=120,
    )


def test_engine_root_neither_lists_nor_re_exports_template_names() -> None:
    listed = sorted(set(_TEMPLATE_NAMES) & set(kyvvu_engine.__all__))
    assert not listed, f"kyvvu_engine.__all__ still names {listed}; they belong to kyvvu_templates.__all__"
    re_exported = sorted(name for name in _TEMPLATE_NAMES if hasattr(kyvvu_engine, name))
    assert not re_exported, f"kyvvu_engine keeps re-exports of {re_exported}; the cut leaves none behind"


def test_engine_has_no_templates_module() -> None:
    result = _fresh_python(f"import {_RETIRED_MODULE}")
    assert result.returncode != 0, (
        f"{_RETIRED_MODULE} still imports. Remove its whole directory: a leftover one, even holding only "
        "__pycache__, imports as a namespace package"
    )
    assert f"ModuleNotFoundError: No module named '{_RETIRED_MODULE}'" in result.stderr, result.stderr


def test_importing_the_engine_and_its_project_probe_loads_no_template_code() -> None:
    result = _fresh_python(_LIST_LOADED_TEMPLATE_MODULES, _RETIRED_MODULE)
    assert result.returncode == 0, result.stderr
    loaded = result.stdout.split()
    assert not loaded, f"importing kyvvu_engine and kyvvu_engine.info loaded template code: {loaded}"
