# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Kyvvu B.V.

"""LIVE integration test -- NOT a unit test, requires a real running backend.

PR D4 (auth-modernization): B3 reassigned list-agents/list-policies/
list-manifests/assign-manifest/list-assignments/unassign-manifest's backend
routes to ``require_user_credential`` (JWT or a ``kind="cli"`` API key), and
D3 rewrote the CLI to authenticate exclusively via a ``kind="cli"`` personal
access token minted through the device-code flow. This module is the
CLI-side integration test that actually proves those two facts hold
together end-to-end, against a real backend -- unlike every other module in
``tests/cli/``, it does not mock ``kyvvu_cli.client.api_get``/``api_post``/
``api_delete``.

What it does, against a real running ``kyvvu-api`` + ``kyvvu-postgres``:

1. Mints a genuine ``kind="cli"`` PAT the same way a real user would --
   ``POST /auth/cli/start`` -> ``POST /auth/cli/approve`` (using a real JWT
   obtained via the magic-link flow for the seeded admin user -- password
   login (``POST /auth/login``) was retired in a later PR, E1, on this same
   branch) -> ``POST /auth/cli/token``. No hand-crafted/fake token, no
   direct DB insert.
2. Calls the real ``list_agents``/``list_policies``/``list_manifests``/
   ``list_assignments`` functions from ``kyvvu_cli.agents``/``policies``/
   ``manifests`` with that PAT wired through the normal
   ``~/.kyvvu/config.toml`` lookup path (temp-dir redirected, same pattern
   as the other ``tests/cli/`` modules) and asserts they complete without
   raising -- i.e. the backend actually accepts a ``kind="cli"`` credential
   on these routes.
3. Calls ``assign_manifest``/``unassign_manifest`` against a manifest path
   that cannot exist (see the "write-path" section below for why a full
   assign -> list -> unassign cycle against a *real* manifest isn't
   exercised here) and asserts the failure is a business-logic 404, not a
   401 -- i.e. authentication itself still succeeds on the write path even
   though this environment has no manifest to assign for real.
4. Negative case: repeats step 2 using a ``kind="agent"`` key (the seeded
   root API key, also used as the demo agents' credential elsewhere in
   docker-compose) and asserts every one of these routes rejects it with
   401 -- proving ``require_user_credential`` actually discriminates by
   ``kind`` rather than accepting any bearer token.

Reachability guard: if the API isn't reachable, every test in this module
is skipped (not failed/errored) -- mirrors the pattern in
``kyvvu-api/app/auth/tests/conftest.py`` (``pytest.mark.postgres`` +
``pytest_collection_modifyitems``, skip cleanly when the live dependency
isn't there), adapted here to a plain module-level probe since this is a
single self-contained module rather than a repo-wide fixture.

Write-path (assign_manifest/unassign_manifest) limitation, reported per the
D4 plan rather than silently skipped: a *real* assign -> list -> unassign
cycle needs a connected GitHub repo with a real manifest file. This sandbox
has no outbound internet access -- `docker logs kyvvu-api` shows every
attempt to auto-connect the demo `Kyvvu/manifests` repo (both `db/seed.py`'s
own seeding and `_seed_demo_repo` on new-org registration) failing with
"422: Could not access repository Kyvvu/manifests", for every org currently
in this database. With zero connected repos, there is no real manifest to
assign against, so the full write cycle cannot be constructed here. What
*is* exercised for the write path: `assign_manifest`/`unassign_manifest`
issue requests against nonexistent repo/assignment ids and get back a
business-logic 404 (proving the request reached and passed
`require_user_credential`) rather than a 401 (which is what the same call
gets under the negative/agent-key case) -- and the negative case itself
covers `POST /assignments` and `DELETE /assignments/{id}` too. The
`list_assignments()` read path is fully exercised for real (empty result).

NOT a bug (corrected after an earlier pass here misread it as one): `GET
/api/v1/policies` (`policies/router.py::list_policies`, the route
`kyvvu_cli.policies.list_policies()` calls) is deliberately
`Depends(require_any_credential)`, not `Depends(require_user_credential)`
like its CRUD siblings (`create_policy`, `get_policy`, `update_policy`,
`delete_policy`). This is intentional, reviewed design (see
`kyvvu-api/app/core/route_authorization.py` and the design doc's
Design-overview `require_any_credential` section): `kyvvu-engine` also
calls this exact route with an agent key for its own policy-fetch
(`GET /api/v1/policies?agent_key=...`), so it has to stay reachable by
`kind="agent"` credentials too -- this is literally the route that broke
every deployed agent's policy-fetch in an earlier round of this plan's own
review process when it was narrowed to `require_user_credential` by
mistake. `TestAgentKindKeyRejected.test_list_policies_accepted` below
asserts the agent-key case *succeeds* here, not that it's rejected --
the opposite of every other route in this test class, on purpose.
"""
from __future__ import annotations

import os
import re
import time
from typing import Any, Iterator

import httpx
import pytest
import typer

# --- Live backend configuration -------------------------------------------------
#
# Defaults match this repo's docker-compose.yml (`kyvvu-api` on host port
# 8000) and `db/seed.py` / the sandbox's current container env
# (KV_SEED_ROOT_EMAIL/KV_SEED_ROOT_API_KEY) and the `kyvvu-api` container
# name in docker-compose.yml (used to scrape the dev-mode-logged magic-link
# URL below -- no SMTP is configured in this sandbox). All are overridable
# so this module also works against a differently-configured stack (e.g.
# CI) without editing the file.
API_URL = os.environ.get("KV_LIVE_TEST_API_URL", "http://localhost:8000").rstrip("/")
# The fallback must be a MAILABLE domain. This defaulted to admin@kyvvu.ai,
# which auth/email.py refuses (not in KV_EMAIL_ALLOWED_DOMAINS), so every
# test in this file errored in setup with
# {"detail":"Failed to send magic link email"} unless the runner happened to
# export KV_SEED_ROOT_EMAIL -- which running under `uv run` does not, since
# that variable lives in .env and is read by docker compose alone.
ADMIN_EMAIL = os.environ.get("KV_SEED_ROOT_EMAIL", "admin@kyvvu.com")
MAILPIT_URL = os.environ.get(
    "KV_LIVE_TEST_MAILPIT_URL", "http://localhost:8025").rstrip("/")
# Seeded via db/seed.py with no explicit `kind=`, so it defaults to
# kind="agent" (core/models.py ApiKey.kind server_default). This is the same
# key docker-compose hands the example agent containers
# (KV_DEMO_API_KEY=${KV_SEED_ROOT_API_KEY}), i.e. a genuinely agent-shaped
# credential, not a fabricated one.
AGENT_KIND_API_KEY = os.environ.get("KV_SEED_ROOT_API_KEY", "KvKey-localdev1234567890abcdef1234567890")

_REACHABILITY_TIMEOUT_SECONDS = 2.0


def _api_reachable() -> bool:
    """Cheap HTTP-level reachability probe against the unauthenticated,
    no-DB `/ping` liveness endpoint -- used to decide skip vs. run, the same
    role `_postgres_reachable()` plays in
    `kyvvu-api/app/auth/tests/conftest.py`."""
    try:
        resp = httpx.get(f"{API_URL}/ping", timeout=_REACHABILITY_TIMEOUT_SECONDS)
        return resp.status_code == 200
    except httpx.HTTPError:
        return False


@pytest.fixture(scope="module", autouse=True)
def live_api_available(loopback_network: set[str]) -> None:
    """Probe the local API after the suite has installed its network guard."""
    if not _api_reachable():
        pytest.skip(
            f"Live Kyvvu API not reachable at {API_URL} (start it with "
            "`docker-compose up -d api postgres` from the repo root, or point "
            "KV_LIVE_TEST_API_URL at a running local instance)"
        )


def _magic_link_token_for(email: str, before: set[str]) -> str:
    """Read the magic-link token for *email* out of Mailpit.

    This used to scrape `docker logs kyvvu-api` for a logged link, which has
    not worked for some time: docker-compose.local.yml sets KV_SMTP_HOST to
    mailpit so the real smtplib path is exercised, and there is deliberately
    NO log-the-link fallback -- an unset KV_SMTP_HOST is an error in every
    environment, because inferring "log it instead" is how dev and stage once
    shipped with passing health checks and impossible logins. The link is
    therefore only ever in the mail, and these tests errored in setup until
    they went looking for it there.

    Same discipline as infra/scripts/auth-loop.py's mailpit backend, which is
    the canonical implementation:

      * the caller snapshots the message IDs BEFORE requesting the link and
        passes them in as *before*; this then polls for one that is NEW.
        Never "most recent" -- the sink is shared with concurrent runs and is
        a 200-message ring buffer.
      * confirm the To: header matches before trusting the body.
      * read the token from the URL FRAGMENT (`#token=`), never a query
        string: a fragment never reaches an access log or a Referer header.

    Args:
        email: Address the link was requested for.
        before: Message IDs present in the sink before the request.

    Returns:
        The raw magic-link token.
    """
    deadline = time.monotonic() + 30.0
    while time.monotonic() < deadline:
        listing = httpx.get(f"{MAILPIT_URL}/api/v1/messages", params={"limit": 200}, timeout=10.0)
        assert listing.status_code == 200, (
            f"Mailpit not reachable at {MAILPIT_URL} (HTTP {listing.status_code}) -- "
            "`make up` starts it; override with KV_LIVE_TEST_MAILPIT_URL"
        )
        for summary in listing.json().get("messages", []) or []:
            if summary["ID"] in before:
                continue
            detail = httpx.get(f"{MAILPIT_URL}/api/v1/message/{summary['ID']}", timeout=10.0)
            if detail.status_code != 200:
                continue  # evicted from the ring buffer between list and fetch
            msg = detail.json()
            recipients = ", ".join(a.get("Address", "") for a in msg.get("To", []) or [])
            if email.lower() not in recipients.lower():
                continue  # another run's mail
            body = msg.get("Text") or msg.get("HTML") or ""
            match = re.search(r"[#?]token=([A-Za-z0-9_\-]+)", body)
            assert match, f"magic-link mail to {email} carried no token:\n{body[:600]}"
            return match.group(1)
        time.sleep(0.5)

    raise AssertionError(f"no magic-link mail to {email} in Mailpit within 30s")


def _mailpit_snapshot() -> set[str]:
    """Message IDs currently in the sink, for `before` above."""
    res = httpx.get(f"{MAILPIT_URL}/api/v1/messages", params={"limit": 200}, timeout=10.0)
    assert res.status_code == 200, f"Mailpit not reachable at {MAILPIT_URL}"
    return {m["ID"] for m in res.json().get("messages", []) or []}


def _mint_jwt_via_magic_link(client: httpx.Client, email: str) -> str:
    """Log in as *email* via the real magic-link flow and return the access
    JWT -- the replacement for the retired password `/auth/login` (E1)."""
    before = _mailpit_snapshot()
    request_resp = client.post("/api/v1/auth/magic-link", json={"email": email})
    if request_resp.status_code == 429:
        # SKIP, not fail. /auth/magic-link allows 5 requests per 15 minutes
        # PER IP (_MAGIC_LINK_RATE_LIMIT_* in auth/router.py), and the limiter
        # is per IP rather than per address -- so running `make test` a few
        # times in a quarter hour exhausts it, as does a developer logging in
        # by hand alongside. That is the environment saying "not now", not a
        # defect in anything under test, and failing on it teaches everyone to
        # ignore a red suite. Same treatment as an unreachable API below, and
        # as kyvvu-web/tests/e2e/refresh-race.spec.js gives the same limiter.
        retry_after = request_resp.headers.get("retry-after", "up to 900")
        pytest.skip(
            f"/auth/magic-link is rate limited (5 per 15 min per IP); "
            f"retry in {retry_after}s"
        )
    assert request_resp.status_code == 200, request_resp.text

    token = _magic_link_token_for(email, before)

    verify_resp = client.post("/api/v1/auth/magic-link/verify", json={"token": token})
    assert verify_resp.status_code == 200, (
        f"Magic-link verify failed for {email}: {verify_resp.status_code} {verify_resp.text}"
    )
    body = verify_resp.json()
    assert body["status"] == "existing_user", (
        f"Expected {email} to already exist (seeded admin); got status={body.get('status')!r}"
    )
    return str(body["access_token"])


def _mint_cli_pat() -> str:
    """Mint a genuine kind="cli" PAT via the real device-code flow.

    magic-link login (JWT) -> cli/start (device_code + user_code) ->
    cli/approve (spends the JWT to approve, as a real human would in the
    browser) -> cli/token (exchanges the now-approved device_code for the
    PAT). No polling loop is needed: approval happens synchronously before
    the token exchange, so cli/token succeeds on the first call.
    """
    with httpx.Client(base_url=API_URL, timeout=15.0) as client:
        jwt = _mint_jwt_via_magic_link(client, ADMIN_EMAIL)

        start_resp = client.post(
            "/api/v1/auth/cli/start",
            json={"device_label": "sdk-live-integration-test"},
        )
        assert start_resp.status_code == 200, start_resp.text
        start = start_resp.json()

        approve_resp = client.post(
            "/api/v1/auth/cli/approve",
            json={"user_code": start["user_code"]},
            headers={"Authorization": f"Bearer {jwt}"},
        )
        assert approve_resp.status_code == 200, approve_resp.text

        token_resp = client.post(
            "/api/v1/auth/cli/token",
            json={"device_code": start["device_code"]},
        )
        assert token_resp.status_code == 200, token_resp.text
        data = token_resp.json()
        assert data["token_type"] == "cli_pat"  # noqa: S105 - literal is a test value or identifier, not a credential
        assert data["access_token"].startswith("KvKey-")
        return str(data["access_token"])


@pytest.fixture(scope="module")
def cli_pat() -> str:
    """A real kind="cli" PAT, minted once for this module via the actual
    device-code flow against the live backend."""
    return _mint_cli_pat()


@pytest.fixture
def cli_env(tmp_path: Any, monkeypatch: pytest.MonkeyPatch, cli_pat: str) -> Iterator[None]:
    """Point `~/.kyvvu/config.toml` at a temp dir (same isolation pattern as
    every other `tests/cli/` module) and store the real CLI PAT + live API
    URL there, so `require_cli_session()` resolves to the real
    thing for the functions under test."""
    monkeypatch.setattr("kyvvu_cli.config._CONFIG_DIR", tmp_path / ".kyvvu")
    monkeypatch.setattr("kyvvu_cli.config._CONFIG_FILE", tmp_path / ".kyvvu" / "config.toml")
    from kyvvu_cli.config import save_cli_auth

    save_cli_auth(api_key=cli_pat, api_url=API_URL)
    yield


class TestCliPatAgainstLiveBackend:
    """Positive case: a genuine kind="cli" PAT succeeds on every route B3
    reassigned to require_user_credential, exercised through the real CLI
    command functions (not mocked HTTP)."""

    def test_list_agents_succeeds(self, cli_env: None, capsys: pytest.CaptureFixture[str]) -> None:
        from kyvvu_cli.agents import list_agents

        list_agents()  # must not raise typer.Exit
        out = capsys.readouterr().out
        assert "kyvvu login" not in out
        assert "rejected" not in out.lower()

    def test_list_policies_succeeds(self, cli_env: None, capsys: pytest.CaptureFixture[str]) -> None:
        from kyvvu_cli.policies import list_policies

        list_policies()
        out = capsys.readouterr().out
        assert "kyvvu login" not in out
        assert "rejected" not in out.lower()

    def test_list_manifests_succeeds(self, cli_env: None, capsys: pytest.CaptureFixture[str]) -> None:
        from kyvvu_cli.manifests import list_manifests

        # No repo is connected in this sandbox (see module docstring) --
        # "No repositories connected." is a valid, non-error outcome here.
        # The point is that auth on GET /api/v1/repos succeeds.
        list_manifests()
        out = capsys.readouterr().out
        assert "kyvvu login" not in out
        assert "rejected" not in out.lower()

    def test_list_assignments_succeeds(self, cli_env: None, capsys: pytest.CaptureFixture[str]) -> None:
        from kyvvu_cli.manifests import list_assignments

        list_assignments()
        out = capsys.readouterr().out
        assert "kyvvu login" not in out
        assert "rejected" not in out.lower()

    def test_assign_manifest_authenticates_but_404s(self, cli_env: None) -> None:
        """No connected repo exists to assign a *real* manifest against
        (see module docstring), so this can't prove a successful assign.
        What it does prove: the request reaches business logic (a 404 for
        a nonexistent repo/agent) rather than being rejected at the
        `require_user_credential` layer (a 401, exercised in the negative
        class below) -- i.e. auth on the write path genuinely succeeds.
        """
        from kyvvu_cli.manifests import assign_manifest

        with pytest.raises(typer.Exit) as exc_info:
            assign_manifest(
                agent_id="agent_0000000000000000",
                repo_id=999999999,
                manifest_path="does-not-exist.yaml",
            )
        assert exc_info.value.exit_code == 1

    def test_unassign_manifest_authenticates_but_404s(self, cli_env: None) -> None:
        """Same reasoning as the assign case above, for DELETE
        /assignments/{id}: a nonexistent assignment id proves auth passed
        (reaches the 404 business-logic check) rather than being rejected
        for the credential's kind."""
        from kyvvu_cli.manifests import unassign_manifest

        with pytest.raises(typer.Exit) as exc_info:
            unassign_manifest(assignment_id=999999999)
        assert exc_info.value.exit_code == 1


class TestAgentKindKeyRejected:
    """Negative case: a genuine kind="agent" key (not kind="cli") must be
    rejected (401) on every one of these routes -- proving
    require_user_credential discriminates by kind, not just "some valid
    bearer token"."""

    @pytest.fixture(autouse=True)
    def _agent_key_env(self, tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr("kyvvu_cli.config._CONFIG_DIR", tmp_path / ".kyvvu")
        monkeypatch.setattr("kyvvu_cli.config._CONFIG_FILE", tmp_path / ".kyvvu" / "config.toml")
        from kyvvu_cli.config import save_cli_auth

        save_cli_auth(api_key=AGENT_KIND_API_KEY, api_url=API_URL)

    def test_list_agents_rejected(self) -> None:
        from kyvvu_cli.agents import list_agents

        with pytest.raises(typer.Exit) as exc_info:
            list_agents()
        assert exc_info.value.exit_code == 5

    def test_list_policies_accepted(self) -> None:
        """GET /api/v1/policies is deliberately require_any_credential, not
        require_user_credential like its CRUD siblings -- kyvvu-engine calls
        this same route with an agent key for its own policy-fetch, so a
        kind="agent" key must succeed here, not be rejected. See module
        docstring for why this is the one intentional exception in this
        test class."""
        from kyvvu_cli.policies import list_policies

        list_policies()  # must not raise/exit -- an agent key is valid here.

    def test_list_manifests_rejected(self) -> None:
        from kyvvu_cli.manifests import list_manifests

        with pytest.raises(typer.Exit) as exc_info:
            list_manifests()
        assert exc_info.value.exit_code == 5

    def test_list_assignments_rejected(self) -> None:
        from kyvvu_cli.manifests import list_assignments

        with pytest.raises(typer.Exit) as exc_info:
            list_assignments()
        assert exc_info.value.exit_code == 5

    def test_assign_manifest_rejected(self) -> None:
        from kyvvu_cli.manifests import assign_manifest

        with pytest.raises(typer.Exit) as exc_info:
            assign_manifest(agent_id="agent_0000000000000000", repo_id=1, manifest_path="x.yaml")
        assert exc_info.value.exit_code == 5

    def test_unassign_manifest_rejected(self) -> None:
        from kyvvu_cli.manifests import unassign_manifest

        with pytest.raises(typer.Exit) as exc_info:
            unassign_manifest(assignment_id=1)
        assert exc_info.value.exit_code == 5

    def test_raw_api_get_gets_401_not_some_other_error(self) -> None:
        """Directly confirms the underlying HTTP response really is 401
        (not e.g. a 422/500 that also happens to raise typer.Exit), using
        the client function `manifests.py`/`agents.py`/`policies.py` all
        actually call under the hood."""
        from kyvvu_cli.client import api_get

        with httpx.Client(base_url=API_URL, timeout=10.0) as raw_client:
            resp = raw_client.get(
                "/api/v1/agents",
                headers={"Authorization": f"Bearer {AGENT_KIND_API_KEY}"},
            )
        assert resp.status_code == 401, resp.text

        # And that api_get() itself turns that into typer.Exit(5), which is
        # what every CLI command above ultimately relies on.
        with pytest.raises(typer.Exit) as exc_info:
            api_get("/api/v1/agents", api_key=AGENT_KIND_API_KEY, api_url=API_URL)
        assert exc_info.value.exit_code == 5
