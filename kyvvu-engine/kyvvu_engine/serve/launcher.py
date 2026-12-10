# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""Local engine server: kyvvu-serve.

Use ``--policy-file manifest.yaml`` for local policies, or ``--api-key`` and
``--agent-key`` to fetch the agent's policies from the platform.
"""

from __future__ import annotations

import os
import signal
import socket
import stat
from pathlib import Path
from typing import TYPE_CHECKING, Annotated, Any

import typer
import yaml

from . import flag_policy_files

if TYPE_CHECKING:
    from kyvvu_engine.io.exceptions import KyvvuBlockedError


def _registration_refusal(error: KyvvuBlockedError) -> str:
    """Name the refusing policies and the profile fields the caller can fix."""
    from kyvvu_engine._decision import policy_label

    violated = [policy for policy in error.result.policies if policy.violated]
    labels = "; ".join(policy_label(policy.name, policy.manifest_name) for policy in violated)
    fields = sorted({str(policy.rule_params["field"]) for policy in violated if "field" in policy.rule_params})
    if fields == ["risk_classification"]:
        hint = "Set risk_classification in your --profile YAML to minimal, limited or high."
    elif fields:
        hint = f"Set {', '.join(fields)} in your --profile YAML to meet these policies."
    else:
        hint = "Update your --profile YAML to meet these policies."
    return " ".join(f"Error: registration refused by {labels}. {hint}".splitlines())


def _exit_zero_after_shutdown(signum: int, frame: Any) -> None:
    """Exit 0 for the stop signal the graceful shutdown already handled.

    Uvicorn already honoured the signal (it set ``should_exit`` and ran the
    lifespan teardown, which stopped the runner). Re-raising it would kill
    the process with the signal's exit code; the shutdown completed, so the
    honest report is 0.
    """
    raise SystemExit(0)


def _run_to_completion(server: Any) -> None:
    """Run *server* and translate the captured stop signal into exit 0.

    Uvicorn swallows SIGINT/SIGTERM into ``should_exit`` for its graceful
    shutdown, then -- from inside ``run()`` -- restores the handlers that
    were in place when ``serve()`` started and re-raises the captured
    signal, so a bare server still dies the way the signal says.
    ``kyvvu-serve`` handles the signal: the graceful shutdown ran, the
    runner flushed and stopped in the app lifespan, and leaving by the
    handled signal's hand would report exit 143 for a shutdown that
    completed. Only a signal uvicorn actually captured is translated: a
    SIGTERM that arrives later must still kill the process, or a wedged
    server could never be stopped.
    """
    # ``capture_signals`` restores the handlers in place when ``run()``
    # starts before re-raising a captured stop signal, so the handler that
    # meets the re-raise is whatever is installed now. Pointing the handled
    # signals at ``_exit_zero`` makes the re-raised SIGTERM/SIGINT -- the
    # one uvicorn already honoured with a graceful shutdown -- exit 0
    # instead of killing the process. Only signals uvicorn captures are
    # touched, and only after they were captured, so a SIGTERM arriving at
    # any other moment still kills the process.
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, _exit_zero_after_shutdown)
    server.run()


def _env_policy_files() -> str:
    """Return ``KV_POLICY_FILE``, normalised, or ``""``."""
    return flag_policy_files([os.environ.get("KV_POLICY_FILE", "")])


def _read_token_file(path: Path) -> str:
    """Read the per-install token, refusing a file that is not private.

    The token guards the private socket, so the file holding it must be a
    regular file owned by the user running this command and readable by no
    one else — a group- or world-readable file has already leaked the
    credential the socket relies on, and starting anyway would pretend the
    guard means something it does not.

    Args:
        path: The ``--token-file`` path.

    Returns:
        The token, with surrounding whitespace stripped.

    Raises:
        typer.Exit: Exit code 1 when the file is missing, not a regular
            file, owned by someone else, group/other accessible, or empty.
    """
    try:
        info = path.stat()
    except OSError:
        typer.echo(f"Error: token file {path} does not exist", err=True)
        raise typer.Exit(1) from None
    if not stat.S_ISREG(info.st_mode):
        typer.echo(f"Error: token file {path} is not a regular file", err=True)
        raise typer.Exit(1) from None
    if info.st_uid != os.getuid():
        typer.echo(f"Error: token file {path} must be owned by the current user", err=True)
        raise typer.Exit(1) from None
    if stat.S_IMODE(info.st_mode) & 0o077:
        typer.echo(
            f"Error: token file {path} must not be group/other accessible (mode {stat.S_IMODE(info.st_mode):04o}; chmod 0600)",
            err=True,
        )
        raise typer.Exit(1) from None
    token = path.read_text(encoding="utf-8").strip()
    if not token:
        typer.echo(f"Error: token file {path} is empty", err=True)
        raise typer.Exit(1) from None
    return token


def serve(
    host: str = "127.0.0.1",
    port: int = 8080,
    uds: Path | None = None,
    token_file: Path | None = None,
    profile: Path | None = None,
    api_url: str | None = None,
    api_key: str | None = None,
    agent_key: str | None = None,
    policy_file: list[str] | None = None,
    allow_ungoverned: bool = False,
    idle_exit: float = 0.0,
    policy_cache_path: str | None = None,
    extension: str | None = None,
) -> None:
    """Start a local policy evaluation server for one agent.

    Run one server per agent. The HTTP routes trust local callers and do not
    authenticate their claimed agent IDs; the ``--uds`` mode binds a private,
    token-authenticated Unix socket instead.

    Args:
        host: Bind address.
        port: Bind port.
        uds: Private Unix-domain socket path. Requires ``token_file``.
        token_file: File holding the per-install token every route on the
            private socket requires (owner-only, mode 0600).
        profile: Agent profile YAML to validate and register before serving.
        api_url: Kyvvu platform API URL, for the fetched-policy mode.
        api_key: Bearer API key, for the fetched-policy mode.
        agent_key: Agent key whose policies to fetch.
        policy_file: Manifest YAML paths to enforce locally. Repeatable, and
            each value may itself be a comma-separated list.
        allow_ungoverned: Start even when no policies are in effect.
        extension: Optional module:callable that installs integration endpoints on the app.
        idle_exit: Stop after this many seconds without a request (0 =
            never, the default). The safeguard for a Claude session that
            dies without SessionEnd leaving its server behind.
    """
    # --uds and --token-file mean nothing without each other: an
    # unauthenticated private socket is exactly the hole this closes, and a
    # token on the public TCP listener contradicts the documented
    # trust-local-callers mode.
    if uds is not None and token_file is None:
        typer.echo(
            "Error: --uds requires --token-file (a mode-0600 file holding the per-install token the private socket requires).",
            err=True,
        )
        raise typer.Exit(1) from None
    if token_file is not None and uds is None:
        typer.echo(
            "Error: --token-file requires --uds; TCP stays the documented trust-local-callers mode and takes no token.",
            err=True,
        )
        raise typer.Exit(1) from None
    token = _read_token_file(token_file) if token_file is not None else None

    import uvicorn

    from kyvvu_engine import AgentProfile, PolicyLoadError, load_manifest_policies

    agent_profile: AgentProfile | None = None
    if profile is not None:
        try:
            document = yaml.safe_load(profile.read_text(encoding="utf-8"))
            agent_profile = AgentProfile.model_validate(document)
        except (OSError, yaml.YAMLError, ValueError) as exc:
            typer.echo(f"Error: invalid agent profile {profile}: {exc}", err=True)
            raise typer.Exit(2) from exc
        if not agent_profile.purpose:
            typer.echo("Error: agent profile requires purpose", err=True)
            raise typer.Exit(2)

    # Resolution, in the order the settings docstring documents: flags outrank
    # environment variables.
    #
    # The subtlety this shape exists for: an *ambient* ``KV_POLICY_FILE`` must
    # never discard credentials the user typed **on the command line**. It used
    # to — the env fallback set ``local_source``, which then blanked
    # ``--api-key``/``--agent-key`` — which inverted the documented precedence
    # and quietly served a different policy set than the one requested. And
    # when nothing is explicit, this defers to the engine's own resolution
    # order (API first, see ``KyvvuSettings.policy_source_kind``) rather than
    # inventing a second, disagreeing one.
    flag_files = flag_policy_files(policy_file)
    explicit_local = bool(flag_files)
    explicit_api = bool(api_key) or bool(agent_key)

    if explicit_local and explicit_api:
        typer.echo(
            "Error: choose one policy source.\n\n"
            "--policy-file enforce policies from this machine; "
            "--api-key / --agent-key fetch an agent's assigned set from the "
            "platform. Passing both leaves it ambiguous which one you meant, "
            "and silently picking a winner is how a server ends up enforcing "
            "something other than what was asked for.\n\n"
            "Drop --api-key / --agent-key to serve the local policies, or "
            "drop --policy-file to serve the platform's.",
            err=True,
        )
        raise typer.Exit(1) from None

    # Resolve credentials: flags > env vars (a ``.env`` fills in unset ones).
    from kyvvu_engine.io.settings import KyvvuSettings

    credential_overrides: dict[str, Any] = {
        name: value for name, value in dict(api_url=api_url, api_key=api_key, agent_key=agent_key).items() if value
    }
    credentials = KyvvuSettings(**credential_overrides)
    resolved_url = credentials.api_url
    resolved_key = credentials.api_key
    resolved_agent = credentials.agent_key

    if explicit_local:
        resolved_files = flag_files
    elif explicit_api or (resolved_key and resolved_agent):
        # The API source is fully configured and nothing local was asked for
        # explicitly: the engine would resolve ``api`` here, so this does too.
        resolved_files = ""
    else:
        resolved_files = _env_policy_files()

    # Validate the manifests here, on the CLI boundary, and refuse to start on
    # a bad one. ``KyvvuRunner`` refuses an unusable *sole* ``policy_file`` at
    # construction too, but it degrades rather than refuses when a fallback
    # exists, so validating here is what makes a typo fatal for a server that
    # would otherwise boot onto a fallback nobody asked for.
    if resolved_files:
        try:
            load_manifest_policies(resolved_files)
        except PolicyLoadError as exc:
            typer.echo(f"Error: {exc}", err=True)
            raise typer.Exit(1) from None

    # A manifest file is a local source. A configured policy
    # cache is not a file here: it is the source in its own right (the engine
    # resolves it to ``disk_cache``), and an ambient credential must not
    # promote a cache-sourced serve to the API source and fetch again --
    # SessionStart already fetched, and the credential the per-session serve
    # carries is for its trace export, not a second policy fetch.
    local_source = bool(resolved_files)

    if not local_source and (not resolved_key or not resolved_agent) and not policy_cache_path:
        # A configured on-disk cache is itself a policy source (the engine
        # resolves it to ``disk_cache``): the per-session serve reads the set
        # the hook fetched, so it needs no credentials and this refusal would
        # only strand it. Only with no cache either is there genuinely no
        # source.
        typer.echo(
            "Error: kyvvu-serve needs a policy source.\n"
            "For local policies, use --policy-file path/to/manifest.yaml. No account is needed.\n"
            f"For platform policies, use --api-url {resolved_url} --api-key KvKey-... --agent-key my-agent.\n"
            "You can also set KV_API_URL, KV_API_KEY and KV_AGENT_KEY.\n"
            "To create an API key, open Workspace → API Keys in the dashboard and select Create API Key.",
            err=True,
        )
        raise typer.Exit(1) from None

    from kyvvu_engine import KyvvuRunner

    overrides: dict[str, Any] = {}
    if policy_cache_path and not local_source and not explicit_api:
        # The on-disk cache is the sole source. Clear the credential fields so
        # the engine resolves ``disk_cache`` and never fetches: with an ambient
        # KV_API_KEY / KV_AGENT_KEY / api_url present, ``policy_source_kind()``
        # would otherwise resolve ``api`` and the serve would re-fetch the set
        # SessionStart already fetched. The cleared values are only overrides;
        # the ambient environment still carries the credential, which the
        # serve's exporter needs to authenticate its trace POST.
        overrides.update(api_url="", api_key="", agent_key="")
    elif local_source:
        # A local source outranks nothing: ``policy_source_kind()`` resolves
        # the API first when it is fully configured, so the credentials are
        # cleared here rather than left to compete. Someone who asked for
        # ``--policy-file`` asked for those policies, not for
        # whatever the environment happens to have exported.
        # Empty strings rather than ``None``: ``create_app`` treats ``None``
        # for these three as "not supplied" and drops it, which would leave
        # ``KyvvuSettings`` reading ``KV_API_KEY`` / ``KV_AGENT_KEY`` back out
        # of the environment. An empty string is supplied and falsy, so the
        # API source cannot resolve.
        overrides.update(
            policy_file=resolved_files,
            api_url="",
            api_key="",
            agent_key="",
        )
    else:
        overrides.update(
            agent_key=resolved_agent,
            api_url=resolved_url,
            api_key=resolved_key,
        )
    if policy_cache_path:
        # The shared on-disk cache: a platform serve reads the set the hook
        # fetched instead of fetching again (and an unreachable platform then
        # costs the serve nothing -- it degrades to the cache, as the engine's
        # source resolution already does for any configured cache).
        overrides["policy_cache_path"] = policy_cache_path
        if not local_source and not (resolved_url and resolved_key and resolved_agent):
            # A cache-sourced serve (no full API credentials): the engine
            # refuses a cache "belonging to another platform agent", comparing
            # the recorded api_url against its own -- which the default URL
            # makes a mismatch for any cache a hook wrote against a real
            # platform. The api_url is not a credential, so clear it to the
            # empty string (like the local source does) rather than let the
            # default stand in: the source stays ``disk_cache`` and the cache
            # the hook fetched under its own agent_key is accepted as its own.
            overrides["api_url"] = ""

    from kyvvu_engine.io.exceptions import KyvvuBlockedError
    from kyvvu_engine.io.platform import KyvvuAPIError

    try:
        app = KyvvuRunner.create_app(profile=agent_profile, token=token, idle_exit_seconds=idle_exit, **overrides)
    except KyvvuBlockedError as exc:
        typer.echo(_registration_refusal(exc), err=True)
        raise typer.Exit(1) from None
    except KyvvuAPIError as exc:
        typer.echo(f"Error: registration failed: {' '.join(str(exc).splitlines())}", err=True)
        raise typer.Exit(1) from None
    if extension is not None:
        import importlib

        module, separator, name = extension.partition(":")
        if not separator:
            raise typer.BadParameter("--extension must be module:callable")
        getattr(importlib.import_module(module), name)(app)
    status = app.state.kyvvu_runner.policy_status()
    if not status.governed and not allow_ungoverned:
        if status.load_state.value == "none_configured" and not local_source and not policy_cache_path:
            message = (
                "Error: no policies are assigned to this agent (load_state: none_configured). "
                "Use --allow-ungoverned to start, then assign policies to the agent in the dashboard."
            )
        else:
            message = (
                f"Error: no policies are in effect (load_state: {status.load_state.value}). "
                "Use --allow-ungoverned to start anyway."
            )
        typer.echo(message, err=True)
        raise typer.Exit(1) from None

    # Print startup summary
    typer.echo("kyvvu-serve — policy evaluation server")
    if local_source:
        typer.echo(f"  Policies:  {resolved_files} (local, no credentials)")
    else:
        typer.echo(f"  API:       {resolved_url}")
        typer.echo(f"  Agent:     {resolved_agent}")
        # The id callers must send: the platform's policies carry it,
        # and the server refuses any other agent_id with 409.
        if status.agent_id:
            typer.echo(f"  Agent id:  {status.agent_id} (send this as agent_id)")
    if uds is not None:
        typer.echo(f"  Socket:    {uds} (token-authenticated)")
        typer.echo("  Endpoints: /evaluate, /record, /end_task, /register_agent, /health")
    else:
        typer.echo(f"  Endpoints: http://{host}:{port}/evaluate, /record, /end_task, /register_agent, /health")

    if uds is not None:
        uds.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Uvicorn resets a socket it creates to 0666, irrespective of umask.
        # Pre-bind it privately; when given a bound socket Uvicorn preserves
        # its mode. This also avoids handing another process a public socket
        # between bind() and a later chmod().
        # A stale socket from a crashed predecessor would make bind() fail with
        # EADDRINUSE and crash-loop a restart; remove it first (socket security review finding 10).
        uds.unlink(missing_ok=True)
        listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            previous_umask = os.umask(0o077)
            try:
                listener.bind(str(uds))
                uds.chmod(0o600)
                listener.set_inheritable(True)
            finally:
                os.umask(previous_umask)
            config = uvicorn.Config(app, fd=listener.fileno())
            server = uvicorn.Server(config)
            # The app's idle monitor asks to stop through this hook; setting
            # should_exit takes uvicorn through the same graceful shutdown a
            # signal does.
            app.state.kyvvu_request_shutdown = lambda: setattr(server, "should_exit", True)
            _run_to_completion(server)
        finally:
            listener.close()
            # Leave no socket inode behind: the next start binds a clean path.
            try:
                uds.unlink(missing_ok=True)
            except OSError:
                pass
    else:
        # The documented trust-local-callers TCP mode. It keeps ``uvicorn.run``
        # (its exit-code contract is the platform's own, and tests patch
        # ``uvicorn.run`` to capture the app); the graceful-shutdown / idle-exit
        # machinery lives on the per-session UDS path below.
        uvicorn.run(app, host=host, port=port)


app = typer.Typer(help="Start one local policy sidecar per agent.", pretty_exceptions_enable=False)


@app.command()
def main(
    extension: Annotated[str | None, typer.Option("--extension", help="Install an integration endpoint (module:callable)")] = None,
    host: Annotated[str, typer.Option("--host", help="Bind address")] = "127.0.0.1",
    port: Annotated[int, typer.Option("--port", help="Bind port")] = 8080,
    uds: Annotated[Path | None, typer.Option("--uds", help="Private Unix-domain socket path")] = None,
    token_file: Annotated[
        Path | None,
        typer.Option(
            "--token-file",
            help="File holding the per-install token the private socket requires (owner-only, mode 0600). Required with --uds.",
        ),
    ] = None,
    profile: Annotated[Path | None, typer.Option("--profile", help="Agent profile YAML")] = None,
    api_url: Annotated[str | None, typer.Option("--api-url", help="Kyvvu platform API URL")] = None,
    api_key: Annotated[str | None, typer.Option("--api-key", help="Bearer API key")] = None,
    agent_key: Annotated[str | None, typer.Option("--agent-key", help="Agent key for policy fetch")] = None,
    policy_file: Annotated[
        list[str] | None,
        typer.Option(
            "--policy-file",
            help="Manifest YAML to enforce locally (repeatable). No credentials needed.",
        ),
    ] = None,
    allow_ungoverned: Annotated[bool, typer.Option("--allow-ungoverned", help="Start even when no policies are in effect.")] = False,
    idle_exit: Annotated[
        float,
        typer.Option(
            "--idle-exit",
            help="Stop after this many seconds without a request (0 = never).",
        ),
    ] = 0.0,
    policy_cache_path: Annotated[
        str | None,
        typer.Option(
            "--policy-cache-path",
            help="On-disk policy cache to load from and refresh into (the per-session serve shares the hook's cache).",
        ),
    ] = None,
) -> None:
    """Start one local policy sidecar per agent; trust local callers."""
    serve(
        host=host,
        port=port,
        uds=uds,
        token_file=token_file,
        profile=profile,
        api_url=api_url,
        api_key=api_key,
        agent_key=agent_key,
        policy_file=policy_file,
        allow_ungoverned=allow_ungoverned,
        idle_exit=idle_exit,
        policy_cache_path=policy_cache_path,
        extension=extension,
    )
