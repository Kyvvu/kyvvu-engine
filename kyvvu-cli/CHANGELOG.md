# Changelog

## [2.0.2] - Unreleased

2.0.0 and 2.0.1 were frozen as release candidates on TestPyPI only and were never published to PyPI; 2.0.2 is the first 2.x release. It contains everything listed under 2.0.1 and 2.0.0 below, with no code changes since 2.0.1: it was re-frozen together with the 2.0.1 integration packages.

## [2.0.1] - Not published

A release candidate on TestPyPI only. Everything listed under 2.0.0 below, plus:

- Fix `kyvvu doctor` to report installed `kyvvu-cli`, `kyvvu-engine` and optional `kyvvu` distribution versions under their own names. A missing decorator package is informational; JSON adds `kyvvu-cli` and includes `kyvvu` only when installed.

## [2.0.0] - Not published

- **Breaking:** Plugin kinds are `harness` / `framework`; integrations JSON keys are `harness_integrations` / `framework_integrations`. Table headings and the doctor check use “Harness integrations” and “Framework integrations”.

- Fix `kyvvu doctor` to report scaffolded offline trace and incident files, preserving explicit sink settings. Show the Local trial check only when an opt-in record exists.

- Fix `kyvvu doctor` to probe the installed serve stack with an in-process health request and report dependency failures before integrations use it.

- Fix newcomer diagnostics and scaffolding: only an authenticated agent-not-found response without cached registration is informational and asks users to confirm the workspace, doctor inspects the installed decorator example policies, connect explicitly selects development only for a newly created `.env`, preserving existing projects and the engine production default, and agent names fall back to their keys. The scaffold saves local traces to `.kyvvu/trace.jsonl`, explains its terminal error, and gives short first-run instructions.

- Keep project `.env` settings out of CLI authentication and networking. `kyvvu connect` shows the selected server before asking for an email and reads the project agent identifier literally. Commands using a saved session send its token to the server that issued it.

- Plugin commands such as `kyvvu claude setup` and `kyvvu acs setup` no longer pick up `KV_API_KEY` or `KV_API_URL` from the project `.env`. Export them or pass the corresponding setup options to use an existing key or a custom platform.

- Fix `kyvvu doctor` for account-less local use: skip the API probe and report missing platform configuration as informational. Configured but unreachable platforms still fail with exit code 1.

- Add offline `kyvvu check` for scripts and CI, sharing the trial steps format and JSON report. Define stable exit codes 0–5; missing or rejected login credentials now return 5.

- Use `kyvvu login`, `kyvvu agent list/assign/unassign/assignments`, `kyvvu manifest list/schema/validate`, and `kyvvu policy list`. Old command names remain hidden aliases for one minor release and print a notice on stderr.
- Add `kyvvu version` alongside `--version`; `-v` / `--verbose` now controls verbosity (repeatable). Global `-q` / `--quiet`, `--no-color` (also `NO_COLOR`), and `--json` work before or after a subcommand. Inspection JSON is written to stdout; messages and logs go to stderr.

If you previously installed `kyvvu-cli[claude-code]`, CLI 2.0 removes that extra.
Install the standalone integration and repair the existing Claude Code hook paths:

```bash
uv tool install kyvvu-claude
kyvvu-claude setup --repair
```

Repair preserves your registration and integration configuration, repoints existing
user and current-project hooks, and is safe to repeat. Run it from each project
that has its own `.claude/settings.json`.

- Discover template and command providers through entry points, accept plain-data diagnostics, and install only the engine among Kyvvu packages.

- Discover kyvvu try from the decorator plugin; remove the kyvvu-baseline dependency.

- Removed `kyvvu serve`. Install `kyvvu-engine[serve]` and run `kyvvu-serve` instead; replace `--baseline` with `--policy-file` pointing at a manifest. The CLI now depends on the base engine without `[serve]`.

## [1.1.0] - 2026-11-13

- **Added:** `kyvvu serve --uds PATH --token-file FILE --idle-exit SECONDS`: a private, token-authenticated serve on a Unix socket that stops itself when idle. This is how kyvvu-claude runs one serve per Claude Code session.
- **Changed:** requires `kyvvu-engine[serve]>=1.1.0`; the `claude-code` extra installs `kyvvu-claude>=1.1.0`.
- **Fixed:** `kyvvu doctor` reports the Claude Code hooks as failing, not installed, when a hook command names a script that does not exist.

## [1.0.0] - 2026-10-30

- **Changed:** depends on `kyvvu-templates>=1.0.0,<2.0.0`; `kyvvu template`
  loads templates from it rather than from the engine.

- Extract the `kyvvu` command from the Python client into `kyvvu-cli`.
- **Added:** the `kyvvu.cli_plugins` entry-point group, through which an
  installed distribution adds a `kyvvu <name>` command, a line in
  `kyvvu integrations` and a `kyvvu doctor` check.
- **Added:** `kyvvu integrations` lists harness integrations and project
  libraries with their exact install commands.
- **Added:** `kyvvu serve --profile`.
- **Changed:** `kyvvu doctor` and `kyvvu template show` inspect the project's
  own interpreter through the engine's project probe
  (`python -m kyvvu_engine.info`).
- **Added:** the `claude-code` extra installs `kyvvu-claude>=1.0.0,<2.0.0`.
- **Added:** `kyvvu init` writes client `AGENTS.md` guidance tied to the scaffold's client version and preserves existing instructions.
- **Added:** offline `kyvvu docs` prints documentation URLs for each installed package version; `kyvvu explain` describes a registered rule or public exception; `kyvvu manifest schema` prints the installed editor schema and `kyvvu manifest validate FILE` uses the native parser and engine loader.
- **Changed:** requires Python 3.11 or newer. There is no `tomli` fallback dependency (`python_version < "3.11"`): the CLI reads TOML with the standard library's `tomllib`. `kyvvu doctor` reports a minimum of 3.11.
