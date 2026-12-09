<p align="center">
  <img src="https://raw.githubusercontent.com/Kyvvu/kyvvu-engine/main/docs/assets/kyvvu-logo.png" alt="Kyvvu" width="96">
</p>

# kyvvu-cli

The `kyvvu` command-line tool for offline policy trials, diagnostics, local
and platform administration. Install with `uv tool install kyvvu-cli`
(or `pip install kyvvu-cli`).

The command runs without the decorator integration (`kyvvu`). See the
[CLI documentation](https://docs.kyvvu.com/) for usage.

## Quick start

Try the built-in policy scenarios locally, with no account or API key:

```bash
uv tool install kyvvu-cli --with kyvvu
kyvvu try
```

To test your own policies, run `kyvvu try --manifest my-policies.yaml`.

## Commands and output

```bash
kyvvu connect          # email confirmation and an agent key in .env
kyvvu login
kyvvu agent list --json
kyvvu agent assignments
kyvvu manifest list
kyvvu manifest schema
kyvvu manifest validate policies.yaml
kyvvu policy list
kyvvu --version       # also: kyvvu version
```

Root options work before or after a subcommand: `-v` / `--verbose` adds detail
on stderr (repeat for more), `-q` / `--quiet` keeps only errors on stderr,
and `--no-color` disables colour. The presence of `NO_COLOR` does the same.
Quiet takes precedence over verbose. `--json` writes machine-readable data to
stdout for `whoami`, `agent list`, `agent assignments`, `manifest list`,
`policy list`, and `integrations`; `doctor --json` and `try --json` also work.
For example, `kyvvu agent list --json | jq '.[].agent_key'`.
The previous command names remain hidden aliases for one minor release,
with a migration notice on stderr.

## CLI plugins


An installed integration declares its provider module in the existing group:

```toml
[project.entry-points."kyvvu.cli_plugins"]
example = "example_agent.cli_plugin"
```

The entry-point name is the displayed integration name and, when `app` is
present, the `kyvvu <name>` command. The module exports:

- `kind`: `"harness"` (default) or `"framework"`.
- `app`: a Typer application, required for harnesses and optional for frameworks.
- `install_hint`: optional non-empty, single-line string, displayed verbatim and
  never executed. The provider owns its installer choice.
- `status() -> str`: optional harness status; absent means `"installed"`.
- `doctor() -> dict[str, str]`: optional diagnostic with `name`, `status`
  (`ok`, `info`, `warn`, `fail`), `detail`, and optional `remedy`.

A framework-only provider can contain just:

```python
kind = "framework"
install_hint = "uv add example-library"
```

`kyvvu integrations --json` returns `harness_integrations` (objects with `name`, `status`,
and optional `install`) and `framework_integrations` (name-to-install-hint mapping). Framework
providers without a hint point at the documentation. With no providers installed,
the arrays/mappings are empty and the text output points at
<https://docs.kyvvu.com/>. Only installed providers can advertise integrations;
there is no built-in catalogue of uninstalled packages. `kyvvu docs` discovers
provider distribution names from installed metadata.

Existing harness modules with only `app` and optional hooks continue to work.
Provider import, metadata-validation and hook failures warn and leave the rest
of the CLI available. Providers never import or depend on `kyvvu_cli`; diagnostics
and repair of integration-specific configuration belong in their own `doctor`
hook or setup command. The shared CLI no longer inspects host-specific settings.

The root CLI publishes invocation output settings in the Click/Typer context's
shared `meta` dictionary: `ctx.meta["kyvvu.quiet"]` is a boolean and
`ctx.meta["kyvvu.verbosity"]` is an integer count (zero by default). Plugins can
read these keys without importing `kyvvu_cli`. When run outside the root CLI,
plugins should default missing keys to `False` and `0`. Quiet mode suppresses
optional diagnostics on stderr while retaining errors and requested output.
The settings are scoped to one invocation.

Command-local options take precedence over global options with the same spelling,
including within short-option clusters. Value-taking options consume the rest of
a short cluster as their value, as in Typer. The root `--json` option is forwarded
to a plugin only when its native `--json` option is a boolean flag.

A hosted integration's setup may call the optional provider
`ctx.meta["kyvvu.connect"]`, passing `api_url=...`, when no key is configured.
The provider returns the new agent key; the integration passes it directly to
its setup logic and never imports the CLI. Standalone setup still accepts
`--api-key` or `KV_API_KEY` and can prompt for a key.
