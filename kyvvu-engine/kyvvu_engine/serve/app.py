# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""FastAPI application factory for kyvvu-serve."""
from __future__ import annotations

import asyncio
import contextlib
import logging
import secrets
import time
from collections.abc import AsyncIterator, Callable
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute

from kyvvu_engine.__version__ import __version__
from kyvvu_engine.errors import PolicyLoadError
from kyvvu_engine.io.exceptions import KyvvuConfigError
from kyvvu_engine.io.platform import PlatformClient, PolicyFetchError
from kyvvu_engine.io.runner import KyvvuRunner
from kyvvu_engine.io.settings import KyvvuSettings
from kyvvu_engine.schemas import AgentProfile, EvalContext, PolicySourceKind
from kyvvu_engine.serve.deps import set_runner
from kyvvu_engine.serve.routes import router

logger = logging.getLogger(__name__)


async def _validation_error(_request: Request, exc: RequestValidationError) -> JSONResponse:
    """Return a 422 that never echoes the rejected input back.

    FastAPI's default handler copies each error's ``input`` into the response.
    Python's JSON parser accepts ``NaN`` and ``Infinity``, which ``Behavior``
    then refuses as not I-JSON -- and echoing that value made the default
    handler crash with a 500. The message already names the offending path.
    """
    errors = [
        {"type": err.get("type"), "loc": list(err.get("loc", ())), "msg": str(err.get("msg", ""))}
        for err in exc.errors()
    ]
    return JSONResponse(status_code=422, content={"detail": errors})


def _presents_install_token(authorization: str, token: str) -> bool:
    """Whether a bearer-credential header value carries the install token.

    Constant-time comparison: the token guards every path on the private
    socket, and a timing oracle on it would hand a local process the secret.
    """
    scheme, _, presented = authorization.partition(" ")
    return (
        scheme.lower() == "bearer"
        and bool(presented)
        and secrets.compare_digest(presented, token)
    )


def should_exit_for_idle(
    *, now: float, last_request: float, idle_seconds: float, in_flight: int
) -> bool:
    """Decide whether the server is idle enough to stop.

    Pure so the monitor's whole decision is tested without a server or a
    sleep. The rules the monitor relies on:

    - ``idle_seconds`` 0 (the ``--idle-exit`` default) means off: the server
      never exits for idleness, however long ago the last request was.
    - a request in flight keeps the server alive, however stale the last
      completed one is -- a long tool call is never killed mid-flight.
    - otherwise the server is idle once ``now - last_request`` reaches the
      threshold.
    """
    if idle_seconds <= 0 or in_flight > 0:
        return False
    return now - last_request >= idle_seconds


class _IdleExitMonitor:
    """Track request activity and ask uvicorn to stop after *seconds* idle.

    The server starts busy (``in_flight`` 1): before startup finishes -- a
    first policy load can take a while -- there is nothing to idle out of,
    and an unprotected monitor would exit before serving once. The app's
    lifespan releases that sentinel when startup completes, which is also
    when the idle clock starts counting.

    ``in_flight`` alone keeps the server alive: it is bumped at the start of
    every request and only removed when the response has finished. That is
    the predicate's "request in flight" half without a second timestamp, so
    ``last_request`` -- set when a request starts -- only ever feeds the
    predicate with no requests in flight.
    """

    def __init__(self, seconds: float) -> None:
        self._seconds = seconds
        self._last_request = time.monotonic()
        self._in_flight = 1  # startup sentinel, released by the lifespan
        self._lock = asyncio.Lock()
        self._wake = asyncio.Event()

    def track_request(self) -> Callable[[], None]:
        """Note a request's start; return the one-shot callback ending it."""
        self._last_request = time.monotonic()
        self._in_flight += 1
        active = True

        def finish() -> None:
            nonlocal active
            if active:  # the response also closes on shutdown; count it once
                active = False
                self._in_flight -= 1

        return finish

    def startup_complete(self) -> None:
        """Release the startup sentinel; the idle clock starts here."""
        self._in_flight -= 1

    async def watch(self, should_exit: Callable[[], None]) -> None:
        """Wake on the threshold and call ``should_exit`` once idle for it.

        An :class:`asyncio` task in the app lifespan, woken by an event
        rather than a poll loop: after every check the next wake lands
        exactly when the current activity could first cross the threshold.
        """
        while True:
            async with self._lock:
                self._wake.clear()
                if should_exit_for_idle(
                    now=time.monotonic(),
                    last_request=self._last_request,
                    idle_seconds=self._seconds,
                    in_flight=self._in_flight,
                ):
                    should_exit()
                    return
                delay = max(0.0, self._seconds - (time.monotonic() - self._last_request))
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(self._wake.wait(), timeout=delay)

    def wake(self) -> None:
        """Re-check idleness now: a request changed the server's activity."""
        self._wake.set()


def create_app(
    *,
    agent_key: str | None = None,
    api_url: str | None = None,
    api_key: str | None = None,
    profile: AgentProfile | None = None,
    token: str | None = None,
    idle_exit_seconds: float = 0.0,
    **settings_kwargs: Any,
) -> FastAPI:
    """Build a FastAPI app backed by a shared KyvvuRunner.

    Configuration arguments are forwarded to :class:`KyvvuSettings`; unset
    values fall back to environment variables / ``.env``.

    Registers a supplied profile with the platform before the initial policy
    fetch, then evaluates its registration against the loaded policies. A
    local policy source evaluates the profile without contacting the platform.
    Configuration and registration errors are fatal; policy-fetch network
    errors are warnings.

    A configuration that names no policy source at all now fails when the
    runner is built rather than on the first ``/evaluate`` request, so
    the construction is inside the same fatal-on-``KyvvuConfigError`` guard as
    the initial fetch.

    Credentials are needed only to *fetch*. A local policy source — passed
    through ``settings_kwargs`` as ``policy_file="manifest.yaml"`` or
    ``policies=[...]`` — boots a server with no account, no API key and no
    network::

        app = create_app(policy_file="my-policies.yaml", api_url="", api_key="")

    ``api_url``/``api_key``/``agent_key`` are dropped when ``None`` (which is
    what makes them optional), so a caller that wants the API source *not* to
    resolve out of the environment must pass empty strings rather than
    ``None``.

    Args:
        agent_key: Agent key for policy fetch.
        api_url: Kyvvu platform API URL.
        api_key: Bearer API key.
        profile: Agent registration details to check before serving.
        token: Per-install bearer token required on every path, for the
            private Unix-socket transport. Decided once, here, so a route
            registered now or later is authenticated too.
        idle_exit_seconds: Stop the server after this long without a
            request (0 = never, the default). A request in flight keeps the
            server alive however long it runs. One ``kyvvu-serve`` runs per
            Claude session, and this is the safeguard for a session that
            dies without SessionEnd (crash, killed terminal) leaving its
            server behind.
        **settings_kwargs: Additional :class:`KyvvuSettings` overrides,
            including the local policy source fields.
    """
    overrides: dict[str, Any] = {k: v for k, v in dict(
        agent_key=agent_key,
        api_url=api_url,
        api_key=api_key,
    ).items() if v is not None}
    overrides.update(settings_kwargs)

    # Build + initial policy fetch — fail fast on config errors, warn on
    # network errors.
    try:
        runner = (
            KyvvuRunner(
                settings=KyvvuSettings(
                    explicit_fields=frozenset(overrides), **overrides
                )
            )
            if overrides
            else KyvvuRunner()
        )
    except (KyvvuConfigError, PolicyLoadError) as exc:
        logger.error("kyvvu-serve: %s", exc)
        raise SystemExit(1) from exc

    source = runner.settings.policy_source_kind()
    registration_data = profile.model_dump() if profile is not None else None
    agent_id = runner.settings.agent_key or "local-agent"
    if profile is not None and source is PolicySourceKind.api:
        registration = PlatformClient(runner.settings).register_agent(profile)
        registration_data = registration.evaluation_data
        agent_id = registration.agent_id

    # ``ensure_policies()`` rather than ``fetch_policies()``: it dispatches on
    # the configured source, so a cache-only deployment (no API credentials,
    # a populated ``policy_cache_path``) boots and serves from its cache
    # instead of exiting on ``agent_key is required to fetch policies``.
    try:
        status = runner.ensure_policies(
            raise_on_not_found=profile is None and source is PolicySourceKind.api,
        )
        logger.info(
            "kyvvu-serve ready: %d policies loaded (source=%s state=%s)",
            status.policy_count,
            status.source,
            status.load_state.value,
        )
    except (KyvvuConfigError, PolicyLoadError) as exc:
        # A policy set that cannot be loaded refuses to start. Serving
        # with nothing while the next TTL "retries" is the fail-open this
        # change removes; only a network failure is worth retrying.
        logger.error("kyvvu-serve: %s", exc)
        raise SystemExit(1) from exc
    except PolicyFetchError as exc:
        logger.error("kyvvu-serve: %s", exc)
        raise
    except Exception as exc:
        logger.warning("kyvvu-serve: initial policy load failed: %s (will retry on TTL)", exc)

    if profile is not None and registration_data is not None:
        runner.evaluate_registration(
            registration_data,
            EvalContext(
                agent_id=agent_id,
                environment=runner.settings.environment,
                agent_allowed_tools=profile.declared_tools,
            ),
        )

    # Announce the startup outcome now: a server whose policy set is empty
    # should say so at boot, not at the first request.
    runner.signal_policy_state()

    set_runner(runner)

    monitor = _IdleExitMonitor(idle_exit_seconds) if idle_exit_seconds > 0 else None

    # The shutdown half of the same guarantee: however the server stops --
    # signal, idle exit, lifespan failure -- the runner flushes every
    # recorded step and queued incident before the process exits. Uvicorn
    # owns the SIGTERM/SIGINT handlers and swallows them into
    # ``should_exit``, so the atexit flush never runs on a signal;
    # the lifespan teardown is the one teardown uvicorn always runs.
    @contextlib.asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        monitor_task = None
        if monitor is not None:
            # ``kyvvu-serve`` plants this hook: it is the one that knows the
            # uvicorn server the monitor asks to stop.
            request_stop = app.state.kyvvu_request_shutdown
            monitor_task = asyncio.create_task(monitor.watch(request_stop))
        try:
            if monitor is not None:
                monitor.startup_complete()
            yield
        finally:
            if monitor_task is not None:
                monitor_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await monitor_task
            runner.stop()

    app = FastAPI(
        title="kyvvu-serve",
        description="Local policy evaluation server for kyvvu-engine",
        version=__version__,
        lifespan=lifespan,
    )
    app.state.kyvvu_runner = runner
    if monitor is not None:

        # A route middleware, not an ASGI wrapper: ``app.router`` is
        # reassigned (not replaced) below while the app keeps serving it,
        # and only a dispatch-style hook is installed without touching the
        # router the route registration loop needs intact.
        @app.middleware("http")
        async def count_in_flight_requests(request: Request, call_next: Any) -> Response:
            finish = monitor.track_request()
            monitor.wake()
            try:
                return await call_next(request)  # type: ignore[no-any-return]
            finally:
                finish()
                monitor.wake()
    if token:

        # The token is checked before routing, so it guards every path this
        # app answers -- its API routes, the Starlette docs routes
        # (``/openapi.json``, ``/docs``, ``/redoc``) and a path nothing serves
        # -- rather than the routes a dependency happens to be folded into
        # Registered after the idle monitor, so it is the
        # outer middleware: a refused request never reaches the app at all.
        @app.middleware("http")
        async def require_install_token(request: Request, call_next: Any) -> Response:
            if not _presents_install_token(request.headers.get("authorization", ""), token):
                return JSONResponse(status_code=401, content={"detail": "unauthorized"})
            return await call_next(request)  # type: ignore[no-any-return]

    app.add_exception_handler(RequestValidationError, _validation_error)  # type: ignore[arg-type]
    # Register the routes on the app itself rather than include their router.
    # On the FastAPI version this repository pins, ``include_router`` leaves a
    # lazy ``_IncludedRouter`` node in ``app.routes`` instead of the
    # ``APIRoute`` objects themselves, and anything enumerating the routes
    # this app serves (the authorization audit in the CLI's tests, OpenAPI
    # tooling) would see nothing to check.
    for route in router.routes:
        if not isinstance(route, APIRoute):
            continue
        app.add_api_route(
            route.path,
            route.endpoint,
            methods=sorted(route.methods or ()),
            name=route.name,
            response_model=route.response_model,
            status_code=route.status_code,
            include_in_schema=route.include_in_schema,
        )
    return app
