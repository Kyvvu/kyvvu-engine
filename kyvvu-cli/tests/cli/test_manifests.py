"""Tests for kyvvu manifest CLI commands."""
from __future__ import annotations

from unittest.mock import patch

import httpx

from typer.testing import CliRunner

from kyvvu_cli.main import app

from .plain_runner import PlainCliRunner

runner = CliRunner()


API = "http://kyvvu.test"


def _session():
    """Supply a stored session for the fake platform."""
    return patch("kyvvu_cli.client.get_cli_auth", return_value={"api_key": "KvKey-cli-fake", "api_url": API})


class TestListManifests:
    """Tests for kyvvu manifest list."""

    def test_no_repos(self):
        with _session(), patch("kyvvu_cli.manifests.api_get") as mock_get:
            mock_get.return_value = []
            result = runner.invoke(app, ["manifest", "list"])
        assert result.exit_code == 0
        assert "No repositories connected" in result.output

    def test_with_manifests(self):

        def mock_api_get(path, **kwargs):
            if path == "/api/v1/repos":
                return [{"id": 1, "owner": "Kyvvu", "name": "manifests"}]
            if "/read/" in path:
                return {
                    "manifest": {
                        "name": "OWASP Top 10",
                        "policy_count": 8,
                        "valid": True,
                    }
                }
            if path == "/api/v1/repos/1/read":
                return {"files": [{"path": "owasp.yaml", "sha": "abc", "size": 100}]}
            return {}

        with _session(), patch("kyvvu_cli.manifests.api_get", side_effect=mock_api_get):
            result = runner.invoke(app, ["manifest", "list"])
        assert result.exit_code == 0
        assert "OWASP Top 10" in result.output

    def test_reuses_single_client_across_fanout(self):
        """the adapter contract P3: the repo/file fan-out shares one httpx client (one connection)."""
        seen_clients = []

        def mock_api_get(path, **kwargs):
            seen_clients.append(kwargs.get("client"))
            if path == "/api/v1/repos":
                return [{"id": 1, "owner": "Kyvvu", "name": "manifests"}]
            if "/read/" in path:
                return {"manifest": {"name": "M", "policy_count": 1, "valid": True}}
            if path == "/api/v1/repos/1/read":
                return {"files": [{"path": "m.yaml", "sha": "a", "size": 1}]}
            return {}

        with _session(), patch("kyvvu_cli.manifests.api_get", side_effect=mock_api_get):
            result = runner.invoke(app, ["manifest", "list"])

        assert result.exit_code == 0
        # Three calls: repos list, repo read, file read — all with a client,
        # and all the SAME client instance (single reused connection).
        assert len(seen_clients) == 3
        assert all(c is not None for c in seen_clients)
        assert all(c is seen_clients[0] for c in seen_clients)


class TestAssignManifest:
    """Tests for kyvvu agent assign."""

    def test_success(self):
        with _session(), patch("kyvvu_cli.manifests.api_post") as mock_post:
            mock_post.return_value = {
                "manifest_name": "OWASP Top 10",
                "policy_count": 8,
            }
            result = runner.invoke(app, [
                "agent", "assign",
                "--agent-id", "agent_abc123",
                "--repo-id", "1",
                "--manifest", "owasp.yaml",
            ])
        assert result.exit_code == 0
        assert "Assigned" in result.output
        assert "8 policies" in result.output

    def test_conflict(self):
        with _session(), patch("kyvvu_cli.manifests.api_post") as mock_post:
            mock_post.side_effect = SystemExit(1)
            result = runner.invoke(app, [
                "agent", "assign",
                "--agent-id", "agent_abc123",
                "--repo-id", "1",
                "--manifest", "owasp.yaml",
            ])
        assert result.exit_code == 1


class TestListAssignments:
    """Tests for kyvvu agent assignments."""

    def test_no_assignments(self):
        with _session(), patch("kyvvu_cli.manifests.api_get") as mock_get:
            mock_get.return_value = []
            result = runner.invoke(app, ["agent", "assignments"])
        assert result.exit_code == 0
        assert "No assignments" in result.output

    def test_with_assignments(self):
        with _session(), patch("kyvvu_cli.manifests.api_get") as mock_get:
            mock_get.return_value = [{
                "agent_id": "agent_abc123",
                "manifest_name": "OWASP Top 10",
                "manifest_path": "owasp.yaml",
                "manifest_sha": "abc123def456",
                "policy_count": 8,
                "created_at": "2026-05-14T12:00:00Z",
            }]
            result = runner.invoke(app, ["agent", "assignments"])
        assert result.exit_code == 0
        assert "OWASP Top 10" in result.output


class TestUnassignManifest:
    """Tests for kyvvu agent unassign."""

    def test_success(self):
        with _session(), patch("kyvvu_cli.manifests.api_delete") as mock_delete:
            result = runner.invoke(app, [
                "agent", "unassign", "--assignment-id", "42",
            ])
        assert result.exit_code == 0
        assert "removed" in result.output.lower()
        mock_delete.assert_called_once()

    def test_not_found(self):
        with _session(), patch("kyvvu_cli.manifests.api_delete") as mock_delete:
            mock_delete.side_effect = SystemExit(1)
            result = runner.invoke(app, [
                "agent", "unassign", "--assignment-id", "999",
            ])
        assert result.exit_code == 1


# ---------------------------------------------------------------------------
# Regression: assignment ids, one-line errors, agent keys
# ---------------------------------------------------------------------------

def _http(handler):
    """Route the CLI's real HTTP client through *handler* (an httpx MockTransport).

    Patches the client factory rather than ``api_post``/``api_get``, so the
    error handling in ``client.py`` runs for real.
    """
    def make_client(api_url=None, timeout=15.0):
        return httpx.Client(base_url=API, transport=httpx.MockTransport(handler))

    return patch("kyvvu_cli.client._make_client", side_effect=make_client)


def _assign(*agent_id: str):
    return runner.invoke(app, [
        "agent", "assign",
        "--agent-id", agent_id[0] if agent_id else "agent_abc123",
        "--repo-id", "1",
        "--manifest", "owasp.yaml",
    ])


def _stderr_lines(result) -> list[str]:
    return [line for line in result.stderr.splitlines() if line.strip()]


class TestAssignmentIds:
    def test_list_assignments_has_id_column(self):
        with _session(), patch("kyvvu_cli.manifests.api_get") as mock_get:
            mock_get.return_value = [{
                "id": 4217,
                "agent_id": "agent_abc123",
                "manifest_name": "OWASP Top 10",
                "manifest_path": "owasp.yaml",
                "manifest_sha": "abc123def456",
                "policy_count": 8,
                "created_at": "2026-05-14T12:00:00Z",
            }]
            result = PlainCliRunner().invoke(app, ["agent", "assignments"], terminal_width=200)
        assert result.exit_code == 0
        header = next(line for line in result.output.splitlines() if "MANIFEST" in line)
        assert header.strip("┃│ ").split()[0] == "ID"
        assert "4217" in result.output

    def test_assign_prints_the_new_assignment_id(self):
        with _session(), patch("kyvvu_cli.manifests.api_post") as mock_post:
            mock_post.return_value = {"id": 4217, "manifest_name": "OWASP Top 10", "policy_count": 8}
            result = _assign()
        assert result.exit_code == 0
        assert "Assignment id: 4217" in result.output


class TestRefusedAssignPrintsOneLine:
    """A refused assign used to print the JSON body and then
    "Failed to assign manifest: 1": typer.Exit is not a SystemExit."""

    def test_409_prints_detail_and_code_once(self):
        detail = (
            "Manifest 'OWASP Top 10' is already assigned to this agent at "
            "'owasp.yaml' (assignment 3)."
        )

        def handler(request: httpx.Request) -> httpx.Response:
            assert request.url.path == "/api/v1/assignments"
            return httpx.Response(409, json={
                "detail": detail,
                "code": "manifest_already_assigned",
                "conflicts": [{"policy": None, "manifest": "OWASP Top 10"}],
            })

        transport = _http(handler)
        with _session(), transport:
            result = _assign()
        assert result.exit_code == 1
        assert _stderr_lines(result) == [f"Error (409 manifest_already_assigned): {detail}"]
        assert "Failed to assign" not in result.output
        assert "{" not in result.output

    def test_404_prints_detail_once(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(404, json={"detail": "Agent not found."})

        transport = _http(handler)
        with _session(), transport:
            result = _assign()
        assert result.exit_code == 1
        assert _stderr_lines(result) == ["Error (404): Agent not found."]

    def test_unassign_404_prints_detail_once(self):
        def handler(request: httpx.Request) -> httpx.Response:
            assert request.method == "DELETE"
            return httpx.Response(404, json={"detail": "Assignment not found."})

        transport = _http(handler)
        with _session(), transport:
            result = runner.invoke(app, ["agent", "unassign", "--assignment-id", "999"])
        assert result.exit_code == 1
        assert _stderr_lines(result) == ["Error (404): Assignment not found."]

    def test_non_json_error_body_is_one_line(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(502, text="<html>\n<body>Bad gateway</body>\n</html>")

        transport = _http(handler)
        with _session(), transport:
            result = _assign()
        assert result.exit_code == 1
        assert _stderr_lines(result) == ["Error (502): <html> <body>Bad gateway</body> </html>"]

    def test_422_validation_list_is_one_line(self):
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(422, json={"detail": [
                {"loc": ["body", "manifest_path"], "msg": "Field required", "type": "missing"},
            ]})

        transport = _http(handler)
        with _session(), transport:
            result = _assign()
        assert result.exit_code == 1
        assert _stderr_lines(result) == ["Validation error: manifest_path: Field required"]


class TestAgentKeyResolution:
    """--agent-id takes the agent key too; a key used to 404."""

    AGENTS = [
        {"agent_id": "agent_1111aaaa", "agent_key": "support-bot", "active": True},
        {"agent_id": "agent_2222bbbb", "agent_key": "billing-bot", "active": True},
    ]

    def _handler(self, seen: list[httpx.Request], agents=None):
        agents = self.AGENTS if agents is None else agents

        def handler(request: httpx.Request) -> httpx.Response:
            seen.append(request)
            if request.method == "GET" and request.url.path == "/api/v1/agents":
                return httpx.Response(200, json=agents)
            if request.method == "POST" and request.url.path == "/api/v1/assignments":
                import json as _json
                body = _json.loads(request.content)
                return httpx.Response(201, json={
                    "id": 7, "agent_id": body["agent_id"],
                    "manifest_name": "Demo", "policy_count": 2,
                })
            if request.method == "GET" and request.url.path == "/api/v1/assignments":
                return httpx.Response(200, json=[])
            return httpx.Response(500, json={"detail": "unexpected"})

        return handler

    def test_key_is_resolved_to_id(self):
        seen: list[httpx.Request] = []
        transport = _http(self._handler(seen))
        with _session(), transport:
            result = _assign("billing-bot")
        assert result.exit_code == 0, result.output
        post = seen[-1]
        assert post.method == "POST"
        assert b'"agent_id":"agent_2222bbbb"' in post.content.replace(b" ", b"")
        assert "agent_2222bbbb" in result.output
        assert "Assignment id: 7" in result.output

    def test_id_is_passed_through_without_a_lookup(self):
        seen: list[httpx.Request] = []
        transport = _http(self._handler(seen))
        with _session(), transport:
            result = _assign("agent_1111aaaa")
        assert result.exit_code == 0, result.output
        assert [r.url.path for r in seen] == ["/api/v1/assignments"]

    def test_unknown_key_is_one_line(self):
        seen: list[httpx.Request] = []
        transport = _http(self._handler(seen))
        with _session(), transport:
            result = _assign("no-such-bot")
        assert result.exit_code == 1
        lines = _stderr_lines(result)
        assert len(lines) == 1
        assert "no-such-bot" in lines[0] and "kyvvu agent list" in lines[0]
        assert all(r.url.path == "/api/v1/agents" for r in seen)

    def test_ambiguous_key_names_the_ids(self):
        seen: list[httpx.Request] = []
        agents = [
            {"agent_id": "agent_1111aaaa", "agent_key": "bot"},
            {"agent_id": "agent_3333cccc", "agent_key": "bot"},
        ]
        transport = _http(self._handler(seen, agents))
        with _session(), transport:
            result = _assign("bot")
        assert result.exit_code == 1
        assert "agent_1111aaaa" in result.stderr and "agent_3333cccc" in result.stderr

    def test_list_assignments_filters_by_resolved_id(self):
        seen: list[httpx.Request] = []
        transport = _http(self._handler(seen))
        with _session(), transport:
            result = runner.invoke(app, ["agent", "assignments", "--agent-id", "support-bot"])
        assert result.exit_code == 0, result.output
        assert seen[-1].url.params["agent_id"] == "agent_1111aaaa"


def test_manifest_repo_id_visible_at_80_columns(monkeypatch):
    from rich.console import Console

    monkeypatch.setattr("kyvvu_cli.manifests.console", Console(width=80, color_system=None))
    def respond(path, **kwargs):
        if path == "/api/v1/repos":
            return [{"id": 61, "owner": "Kyvvu", "name": "manifests"}]
        if "/read/" in path:
            return {"manifest": {"name": "OWASP Top 10 Default Security Template", "policy_count": 8, "valid": True}}
        return {"files": [{"path": "manifests/security/owasp-agentic-default.yaml"}]}

    with _session(), patch("kyvvu_cli.manifests.api_get", side_effect=respond):
        result = PlainCliRunner().invoke(app, ["manifest", "list"], terminal_width=80)
    assert result.exit_code == 0, result.output
    for header in ("MANIFEST", "FILE", "REPO ID", "POLICIES", "VALID"):
        assert header in result.output
    assert "61" in result.output
    assert "8" in result.output
    assert "✓" in result.output
    assert "…" not in result.output
    rows = [line.split("│")[1:-1] for line in result.output.splitlines() if "│" in line]
    assert "".join(row[0].replace(" ", "") for row in rows) == "OWASPTop10DefaultSecurityTemplate"
    assert "".join(row[1].strip() for row in rows) == "manifests/security/owasp-agentic-default.yaml"
    assert max(map(len, result.output.splitlines())) <= 80
