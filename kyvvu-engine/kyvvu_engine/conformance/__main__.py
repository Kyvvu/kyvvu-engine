"""Run cases, scaffold a rule case, or snapshot an AAG trace."""

import argparse
import sys
from pathlib import Path

import yaml
from jsonschema.exceptions import ValidationError

from kyvvu_engine.conformance import run_suite
from kyvvu_engine.conformance.authoring import from_trace, scaffold


def main() -> int:
    parser = argparse.ArgumentParser(description="Run YAML policy cases or author them with new / from-trace.")
    commands = parser.add_subparsers(dest="command", required=True)
    run = commands.add_parser("run", help="Run a directory (the run keyword is optional).")
    run.add_argument("directory", type=Path)
    new = commands.add_parser("new", help="Scaffold a case with expect: TODO placeholders.")
    new.add_argument("rule_type")
    new.add_argument("path", type=Path)
    trace = commands.add_parser("from-trace", help="Snapshot installed-engine decisions for an AAG export.")
    trace.add_argument("trace", type=Path)
    trace.add_argument("--policy", type=Path, required=True)
    trace.add_argument("--name", help="Policy name to select from a manifest.")
    trace.add_argument("out", type=Path)
    arguments = sys.argv[1:]
    if arguments and arguments[0] not in {"run", "new", "from-trace", "-h", "--help"}:
        arguments.insert(0, "run")
    args = parser.parse_args(arguments)
    try:
        if args.command == "run":
            return run_suite(args.directory)
        if args.command == "new":
            scaffold(args.rule_type, args.path)
        else:
            from_trace(args.trace, args.policy, args.name, args.out)
    except (OSError, ValueError, yaml.YAMLError, ValidationError) as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1
    return 0


raise SystemExit(main())
