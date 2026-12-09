# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Root parsing for options accepted anywhere in a command path."""
from __future__ import annotations

import io
import logging
import os
import re
import sys
from contextlib import redirect_stderr, redirect_stdout
from typing import TYPE_CHECKING, Any, TextIO

from typer.core import TyperCommand, TyperGroup, TyperOption

from kyvvu_cli.output import OutputOptions, options

if TYPE_CHECKING:
    from typer._click.core import Context


_ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


class _ColorStream:
    """Apply no-color even to plugins with their own pre-created Rich console."""

    def __init__(self, stream: TextIO, output: OutputOptions) -> None:
        self.stream = stream
        self.output = output

    def write(self, text: str) -> int:
        try:
            self.stream.write(_ANSI.sub("", text) if self.output.no_color else text)
        except BrokenPipeError:
            self._discard_pipe()
        return len(text)

    def flush(self) -> None:
        try:
            self.stream.flush()
        except BrokenPipeError:
            self._discard_pipe()

    def fileno(self) -> int:
        return self.stream.fileno()

    def _discard_pipe(self) -> None:
        # Discard buffered output too, so interpreter shutdown stays quiet.
        try:
            descriptor = self.stream.fileno()
        except (OSError, io.UnsupportedOperation):
            return
        with open(os.devnull, "w") as sink:
            os.dup2(sink.fileno(), descriptor)

    def isatty(self) -> bool:
        return self.stream.isatty()

    @property
    def encoding(self) -> str:
        return self.stream.encoding or 'utf-8'


def _loggers() -> set[str]:
    """Include installed Kyvvu providers without naming them."""
    return {"kyvvu", "kyvvu_cli", "kyvvu_engine"} | {
        name.split(".", 1)[0] for name in logging.Logger.manager.loggerDict if name.startswith("kyvvu_")
    }

_GLOBAL_FLAGS = {'--verbose', '-v', '--quiet', '-q', '--no-color', '--json'}


def _boolean_json(command: TyperCommand | TyperGroup) -> bool:
    return any(isinstance(p, TyperOption) and '--json' in p.opts
               and p.is_bool_flag and not p.count for p in command.params)


def _scan_option(
    arg: str, command: TyperCommand | TyperGroup, root: TyperGroup,
) -> tuple[list[str], list[str], int]:
    """Split global flags from local options, retaining Click's short-value boundary."""
    local = {opt: p for p in command.params if isinstance(p, TyperOption)
             for opt in (*p.opts, *p.secondary_opts)} if command is not root else {}
    flags: list[str] = []
    remaining: list[str] = []
    whole_option = arg.startswith('--') or arg in local
    parts = [arg.split('=', 1)[0]] if whole_option else ['-' + char for char in arg[1:]]
    for index, flag in enumerate(parts):
        param = local.get(flag)
        # Only a boolean JSON switch shares the root JSON contract.
        global_owned = param is None or (flag == '--json' and _boolean_json(command))
        if global_owned and flag in _GLOBAL_FLAGS and (not whole_option or '=' not in arg):
            flags.append(flag)
            continue
        if whole_option:
            remaining.append(arg)
            attached = '=' in arg
        else:
            remaining.append(flag)
            attached = index + 1 < len(parts)
        if param is not None and not param.is_flag and not param.count:
            if not whole_option and attached:
                remaining[-1] += arg[index + 2:]
            return flags, remaining, max(0, param.nargs - int(attached))
        if param is None:
            # Leave unknown options to the native parser, including their tail.
            if not whole_option:
                remaining[-1] += arg[index + 2:]
            break
    return flags, remaining, 0


class CommandGroup(TyperGroup):
    """Hoist global flags while preserving option values and literal arguments."""

    def main(self, *args: Any, **kwargs: Any) -> Any:
        output = OutputOptions(no_color='NO_COLOR' in os.environ)
        token = options.set(output)
        root = logging.getLogger()
        handlers, level = root.handlers[:], root.level
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("%(levelname)s: %(message)s"))
        root.handlers = [handler]
        root.setLevel(logging.WARNING)
        levels = {name: logging.getLogger(name).level for name in _loggers()}
        try:
            with redirect_stdout(_ColorStream(sys.stdout, output)), redirect_stderr(_ColorStream(sys.stderr, output)):
                handler.setStream(sys.stderr)
                return super().main(*args, **kwargs)
        finally:
            root.handlers = handlers
            root.setLevel(level)
            for name, previous in levels.items():
                logging.getLogger(name).setLevel(previous)
            options.reset(token)

    def parse_args(self, ctx: Context, args: list[str]) -> list[str]:
        flags: list[str] = []
        remaining: list[str] = []
        command: TyperCommand | TyperGroup = self
        native_json = False
        pending = 0
        for index, arg in enumerate(args):
            if pending:
                remaining.append(arg)
                pending -= 1
            elif arg == '--':
                remaining.extend(args[index:])
                break
            elif arg.startswith('-') and arg != '-':
                found, kept, pending = _scan_option(arg, command, self)
                flags.extend(found)
                remaining.extend(kept)
            else:
                remaining.append(arg)
                if isinstance(command, TyperGroup) and arg in command.commands:
                    child = command.commands[arg]
                    if not isinstance(child, (TyperCommand, TyperGroup)):
                        raise TypeError(f"Unsupported CLI command: {type(child).__name__}")
                    command = child
                    native_json = _boolean_json(command)
        output = options.get()
        output.quiet = any(flag in {'-q', '--quiet'} for flag in flags)
        output.verbose = sum(1 if flag == '--verbose' else len(flag) - 1
                             for flag in flags if flag == '--verbose' or flag.startswith('-v'))
        log_level = (logging.ERROR if output.quiet else logging.DEBUG if output.verbose > 1
                     else logging.INFO if output.verbose else logging.WARNING)
        for handler in logging.getLogger().handlers:
            handler.setLevel(log_level)
        for name in _loggers():
            logging.getLogger(name).setLevel(log_level)
        ctx.meta['kyvvu.quiet'] = output.quiet
        ctx.meta['kyvvu.verbosity'] = output.verbose
        output.no_color = output.no_color or '--no-color' in flags
        if output.no_color:
            ctx.color = False
        # Plugins own their JSON contract. Forward the option to their native
        # parser as well, including when it appeared before the command name.
        if '--json' in flags and native_json:
            position = remaining.index('--') if '--' in remaining else len(remaining)
            remaining.insert(position, '--json')
        return super().parse_args(ctx, [*flags, *remaining])
