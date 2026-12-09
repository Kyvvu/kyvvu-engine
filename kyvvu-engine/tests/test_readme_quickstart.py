# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""The README's offline quickstart is executed, not just written.

Acceptance criterion 2 of local policy support names this page specifically: the
credential-free path must be *the first thing* in the engine README's
quickstart. A quickstart that has drifted from the code is worse than none —
it is the first thing a prospective user runs, and package data validation established the
precedent that a doc promising specific output has that output executed by
CI rather than trusted.

So this test extracts the quickstart's own manifest and its own Python,
verbatim, runs them in a temporary directory, and asserts the two outputs the
page tells the reader to expect: the load report and the block.
"""
from __future__ import annotations

import contextlib
import io
from pathlib import Path

import pytest

_README = Path(__file__).resolve().parents[1] / "README.md"


def _claimed_outputs(source: str) -> list[str]:
    """Return the output the quickstart's own comments promise.

    Read out of the page rather than restated here, and this is not a
    stylistic preference: a test that hardcodes the expected strings passes
    happily after someone edits the comment a reader actually believes, which
    leaves the page free to drift in the one direction that matters. Verified
    by drifting the comment and watching this fail.

    Two comments carry claims:

    - ``# enforcing 1 1 []`` on its own line, under the ``print`` of the load
      report.
    - ``# Step 'run_script' blocked (risk_score=1.00): …`` inline beside
      ``print(exc)``. Everything up to the ellipsis is the claim; the rest is
      the violated policy's name, which the page elides.

    Args:
        source: The quickstart's Python source.

    Returns:
        The claimed output fragments, in document order.

    Raises:
        AssertionError: If the two claims are not both found. A quickstart
            that stops promising its output must fail here rather than leave
            this test asserting nothing.
    """
    claims: list[str] = []
    for line in source.splitlines():
        _, _, comment = line.partition("#")
        comment = comment.strip()
        if comment.startswith("enforcing "):
            claims.append(comment)
        elif comment.startswith("Step "):
            claims.append(comment.split("\u2026")[0].split("...")[0].strip())

    assert len(claims) == 2, (
        f"expected the quickstart to promise its load report and its block, "
        f"found {claims}"
    )
    return claims


def _first_fenced_block(text: str, language: str) -> str:
    """Return the first ```<language> fenced block in *text*.

    Args:
        text: The markdown source.
        language: The fence's language tag, e.g. ``"python"``.

    Returns:
        The block's contents, newline-terminated.
    """
    opening = f"```{language}"
    lines = text.splitlines()
    for index, line in enumerate(lines):
        if line.strip() != opening:
            continue
        body: list[str] = []
        for following in lines[index + 1:]:
            if following.strip() == "```":
                return "\n".join(body) + "\n"
            body.append(following)
        raise AssertionError(f"unterminated ```{language} block in README.md")
    raise AssertionError(f"no ```{language} block found in README.md")


@pytest.fixture
def quickstart() -> tuple[str, str]:
    """Return the quickstart's ``(manifest_yaml, python_source)``.

    The first fenced block of each language *is* the offline quickstart,
    because local policy support's acceptance criterion is that this path comes first. Both
    are asserted to look like themselves, so a future edit that moves another
    block above them fails here instead of silently testing the wrong thing —
    which would leave the quickstart unexecuted while the test still passed.
    """
    text = _README.read_text(encoding="utf-8")
    manifest = _first_fenced_block(text, "yaml")
    source = _first_fenced_block(text, "python")

    assert "my-policies.yaml" in manifest, "the first yaml block is not the manifest"
    assert "policy_file=" in source, (
        "the first python block is not the offline quickstart — the "
        "credential-free path must come first"
    )
    return manifest, source


def test_the_offline_quickstart_runs_verbatim_and_prints_what_it_claims(
    quickstart: tuple[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Run the page's own manifest and Python, and check its own two outputs.

    The expected output is read out of the page's own comments (see
    :func:`_claimed_outputs`), so editing a comment a reader believes without
    changing the behavior fails here.
    """
    manifest, source = quickstart

    # ``policy_file="my-policies.yaml"`` is relative, exactly as a reader
    # would run it, so the manifest has to be the cwd's.
    (tmp_path / "my-policies.yaml").write_text(manifest, encoding="utf-8")
    monkeypatch.chdir(tmp_path)

    # A reader following the page has no KV_* exported. More to the point, an
    # ambient KV_API_KEY would move the snippet onto the API source and the
    # page would stop being a test of the offline path at all.
    for name in (
        "KV_API_URL", "KV_API_KEY", "KV_AGENT_KEY", "KV_POLICY_FILE",
        "KV_POLICY_CACHE_PATH", "KV_LOG_LOCATION",
    ):
        monkeypatch.delenv(name, raising=False)

    captured = io.StringIO()
    namespace: dict[str, object] = {"__name__": "__readme_quickstart__"}
    compiled = compile(source, "kyvvu-engine/README.md#quickstart", "exec")
    with contextlib.redirect_stdout(captured):
        exec(compiled, namespace)  # noqa: S102 - executing our own documentation

    printed = captured.getvalue()
    for claim in _claimed_outputs(source):
        assert claim in printed, f"the page promises {claim!r}; it printed {printed!r}"


def test_the_quickstart_does_not_depend_on_an_ambient_environment(
    quickstart: tuple[str, str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """It must also work for a reader who already has an account.

    ``KV_API_KEY`` and friends are exported on the machine of anyone who has
    used the platform, and the snippet claims no credentials are needed. If
    ambient credentials changed its behavior, the claim would hold only for
    a clean shell.
    """
    manifest, source = quickstart
    (tmp_path / "my-policies.yaml").write_text(manifest, encoding="utf-8")
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("KV_API_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("KV_API_KEY", "KvKey-should-never-be-used")
    monkeypatch.setenv("KV_AGENT_KEY", "should-never-be-used")

    captured = io.StringIO()
    compiled = compile(source, "kyvvu-engine/README.md#quickstart", "exec")
    with contextlib.redirect_stdout(captured):
        exec(compiled, {"__name__": "__readme_quickstart__"})  # noqa: S102 - executes our own README example

    printed = captured.getvalue()
    for claim in _claimed_outputs(source):
        assert claim in printed, f"the page promises {claim!r}; it printed {printed!r}"


def test_the_offline_path_is_the_first_quickstart_on_the_page() -> None:
    """local policy support AC 2, as a text assertion rather than a promise in a PR body."""
    text = _README.read_text(encoding="utf-8")
    quickstart_at = text.index("\n## Quickstart\n")
    offline_at = text.index("### 1. Offline", quickstart_at)
    platform_at = text.index("### 2. Platform-connected", quickstart_at)

    assert quickstart_at < offline_at < platform_at
    # And nothing may reintroduce credentials above the offline heading.
    preamble = text[quickstart_at:offline_at]
    assert "api_key" not in preamble
