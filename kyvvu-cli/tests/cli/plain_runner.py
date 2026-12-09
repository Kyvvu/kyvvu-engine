"""A CliRunner whose captured output carries no ANSI styling."""

from __future__ import annotations

import re

from typer.testing import CliRunner

#: One SGR escape sequence -- what rich emits around a styled run.
_SGR = re.compile(rb"\x1b\[[0-9;]*m")


class PlainCliRunner(CliRunner):
    """A runner whose captured output carries no ANSI styling.

    WHY THIS EXISTS. ``kyvvu try`` renders through rich, which emits SGR
    escape codes around a styled run when it believes the terminal can show
    them. Those codes land INSIDE the sentences these tests assert on::

        '\x1b[1mkyvvu try\x1b[0m — enforcement with no account, ...'

    so ``"kyvvu try — enforcement with no account, ..." in result.output`` is
    no longer a contiguous substring and fails -- even though the text on
    screen is exactly right.

    That split the suite by environment. CI has no capable ``TERM``, rich
    emits plain text, and four tests passed; a developer's terminal is
    capable, so the same four failed. ``make test`` was green in one place
    and red in the other, for a difference in nothing the tests are about.

    STRIPPING RATHER THAN PINNING ``TERM=dumb`` for the suite. These tests
    assert WHAT THE COMMAND SAYS, and styling is presentation. Forcing the
    environment would fix the symptom by making every machine pretend to be
    CI, and would leave the assertions sensitive to something they do not
    mean to test. It would also keep hiding the real risk: styling that
    diverges between the plain path CI sees and the styled one a human sees.

    Shared by every test that asserts on rich-rendered output
    (``test_try_cmd.py``, ``test_serve_install.py``): CI forces colour for
    some jobs, so ``--help`` output is styled there too.
    """

    def invoke(self, *args, **kwargs):  # type: ignore[no-untyped-def]
        """Invoke as usual, then remove styling from what was captured."""
        result = super().invoke(*args, **kwargs)
        # click 8.5 keeps three separate buffers; older ones keep fewer, so
        # each is stripped only if it is there.
        for attr in ("stdout_bytes", "stderr_bytes", "output_bytes"):
            try:
                raw = getattr(result, attr)
            except (AttributeError, ValueError):
                continue  # not captured separately by this click version
            if raw:
                setattr(result, attr, _SGR.sub(b"", raw))
        return result
