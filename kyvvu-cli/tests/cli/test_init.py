"""Tests for kyvvu init command."""
from __future__ import annotations

import ast

import pytest
from typer.testing import CliRunner

from kyvvu_cli.main import app

runner = CliRunner()


@pytest.fixture(autouse=True)
def _tmp_config(tmp_path, monkeypatch):
    """Never read the developer's own ``~/.kyvvu/config.toml``: ``init`` now
    consults the stored CLI session, so a real login would change the output."""
    monkeypatch.setattr("kyvvu_cli.config._CONFIG_DIR", tmp_path / ".kyvvu")
    monkeypatch.setattr("kyvvu_cli.config._CONFIG_FILE", tmp_path / ".kyvvu" / "config.toml")


def test_init_creates_project(tmp_path):
    result = runner.invoke(app, ["init", str(tmp_path / "my-agent")])
    assert result.exit_code == 0
    assert "Created" in result.output

    proj = tmp_path / "my-agent"
    assert (proj / "agent.py").exists()
    assert (proj / "requirements.txt").exists()
    assert (proj / ".env.example").exists()
    assert (proj / ".gitignore").exists()
    assert (proj / "README.md").exists()


def test_init_no_auth_required(tmp_path):
    """Init should succeed without any API key or JWT."""
    result = runner.invoke(app, ["init", str(tmp_path / "no-auth")])
    assert result.exit_code == 0
    assert "Created" in result.output
    assert (tmp_path / "no-auth" / "agent.py").exists()


def test_init_writes_client_agent_instructions(tmp_path):
    from kyvvu_cli.supported import SDK_VERSION as __version__

    result = runner.invoke(app, ["init", str(tmp_path / "guided")])
    assert result.exit_code == 0, result.output
    instructions = (tmp_path / "guided" / "AGENTS.md").read_text()
    assert f"https://docs.kyvvu.com/v/kyvvu/{__version__}/llms.txt" in instructions
    assert "kyvvu explain" in instructions
    assert "kyvvu manifest validate" in instructions
    assert "kv.start_task()" in instructions and "kv.end_task()" in instructions
    assert "$SDK_VERSION" not in instructions


def test_init_preserves_existing_agent_instructions(tmp_path):
    target = tmp_path / "existing"
    target.mkdir()
    instructions = target / "AGENTS.md"
    instructions.write_text("# Our project\nKeep these instructions.\n")
    result = runner.invoke(app, ["init", str(target)], input="y\n")
    assert result.exit_code == 0, result.output
    assert instructions.read_text() == "# Our project\nKeep these instructions.\n"
    assert "AGENTS.md" in result.output and "preserved" in result.output.lower()


def test_init_into_a_non_empty_named_directory_asks_first(tmp_path):
    """Declining leaves an existing project's files as they were."""
    target = tmp_path / "existing"
    target.mkdir()
    (target / "agent.py").write_text("# my agent\n")

    result = runner.invoke(app, ["init", str(target)], input="n\n")

    assert "not empty" in result.output
    assert (target / "agent.py").read_text() == "# my agent\n"
    assert not (target / "README.md").exists()


def test_init_into_a_non_empty_named_directory_proceeds_when_confirmed(tmp_path):
    target = tmp_path / "existing"
    target.mkdir()
    (target / "agent.py").write_text("# my agent\n")

    result = runner.invoke(app, ["init", str(target)], input="y\n")

    assert result.exit_code == 0, result.output
    assert "Created" in result.output
    assert (target / "agent.py").read_text() != "# my agent\n"


def test_init_into_an_empty_named_directory_does_not_ask(tmp_path):
    target = tmp_path / "empty"
    target.mkdir()

    result = runner.invoke(app, ["init", str(target)])

    assert result.exit_code == 0, result.output
    assert "not empty" not in result.output
    assert (target / "agent.py").exists()


def test_init_shows_next_steps(tmp_path):
    result = runner.invoke(app, ["init", str(tmp_path / "test-proj")])
    assert "Next steps" in result.output
    assert "pip install" in result.output
    assert "kyvvu connect" in result.output
    assert "python agent.py" in result.output


def test_agent_py_is_valid_python(tmp_path):
    runner.invoke(app, ["init", str(tmp_path / "test-proj")])
    source = (tmp_path / "test-proj" / "agent.py").read_text()
    ast.parse(source)  # must not raise


def test_readme_contains_project_name(tmp_path):
    runner.invoke(app, ["init", str(tmp_path / "cool-agent")])
    readme = (tmp_path / "cool-agent" / "README.md").read_text()
    assert "cool-agent" in readme


def test_requirements_has_kyvvu(tmp_path):
    runner.invoke(app, ["init", str(tmp_path / "x")])
    reqs = (tmp_path / "x" / "requirements.txt").read_text()
    assert "kyvvu" in reqs


def test_requirements_name_the_supported_sdk_range(tmp_path):
    """The scaffold names the client of the release set this CLI ships in."""
    from kyvvu_cli.supported import SDK_VERSION

    runner.invoke(app, ["init", str(tmp_path / "floor")])
    reqs = (tmp_path / "floor" / "requirements.txt").read_text().split()
    from packaging.requirements import Requirement
    from packaging.version import Version

    requirement, = map(Requirement, reqs)
    assert requirement.name == "kyvvu"
    version = Version(SDK_VERSION)
    assert version in requirement.specifier
    assert Version(f"{version.major + 1}.0.0") not in requirement.specifier


def test_every_annotated_scaffold_function_actually_returns(tmp_path):
    """The scaffold must not promise ``-> str`` and return ``None`` (local policy support, D2).

    ``handle_request`` had no ``return`` at all, so the demo's own success
    message printed ``Result: None`` — the first impression of an enforcement
    product was silence and a ``None``. Checked structurally, across every
    annotated function in the file, rather than by naming the one that was
    broken: the next one to grow the same defect should fail here too.
    """
    runner.invoke(app, ["init", str(tmp_path / "returns")])
    tree = ast.parse((tmp_path / "returns" / "agent.py").read_text())

    offenders = []
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        if node.returns is None or _annotation_is_none(node.returns):
            continue
        returns_a_value = any(
            isinstance(inner, ast.Return) and inner.value is not None
            for inner in ast.walk(node)
        )
        if not returns_a_value:
            offenders.append(node.name)

    assert offenders == []


def _annotation_is_none(annotation):
    """True for a ``-> None`` annotation, which promises no value."""
    return isinstance(annotation, ast.Constant) and annotation.value is None


def _env_lines(path):
    return (path / ".env.example").read_text().splitlines()


def test_env_example_keeps_the_commented_default_without_a_session(tmp_path):
    runner.invoke(app, ["init", str(tmp_path / "nosession")])
    lines = _env_lines(tmp_path / "nosession")
    assert "# KV_API_URL=https://platform.kyvvu.com   # uncomment to override" in lines
    assert not any(ln.startswith("KV_API_URL=") for ln in lines)


def test_env_example_keeps_the_commented_default_for_a_default_session(tmp_path):
    from kyvvu_cli.config import save_cli_auth

    save_cli_auth(api_key="KvKey-cli", api_url="https://platform.kyvvu.com/")
    result = runner.invoke(app, ["init", str(tmp_path / "prod")])
    assert result.exit_code == 0, result.output
    lines = _env_lines(tmp_path / "prod")
    assert not any(ln.startswith("KV_API_URL=") for ln in lines)
    assert "logged in to" not in result.output


def test_env_example_sets_the_session_url_when_logged_in_elsewhere(tmp_path):
    """A CLI logged in to dev must not scaffold an agent that calls production.

    The dev key would be rejected there as if it had been revoked.
    """
    from kyvvu_cli.config import save_cli_auth

    save_cli_auth(api_key="KvKey-cli", api_url="https://platform-dev.example.com/")
    result = runner.invoke(app, ["init", str(tmp_path / "dev")])
    assert result.exit_code == 0, result.output
    lines = _env_lines(tmp_path / "dev")
    assert "KV_API_URL=https://platform-dev.example.com" in lines
    assert not any(ln.startswith("# KV_API_URL=") for ln in lines)
    assert "KV_API_URL=https://platform-dev.example.com" in result.output


def test_env_example_ignores_an_unreadable_config(tmp_path):
    """``init`` needs no session, so a corrupt config is no session."""
    cfg = tmp_path / ".kyvvu" / "config.toml"
    cfg.parent.mkdir()
    cfg.write_text("this is [not toml")
    result = runner.invoke(app, ["init", str(tmp_path / "corrupt")])
    assert result.exit_code == 0, result.output
    assert not any(ln.startswith("KV_API_URL=") for ln in _env_lines(tmp_path / "corrupt"))


def test_scaffold_gets_its_platform_key_through_connect(tmp_path):
    project = tmp_path / "connected"
    result = runner.invoke(app, ["init", str(project)])
    assert result.exit_code == 0
    assert "kyvvu connect" in result.output
    for filename in ("agent.py", "README.md"):
        text = (project / filename).read_text()
        assert "kyvvu connect" in text
        assert "Workspace -> API Keys" not in text
        assert "cannot mint an agent key" not in text


def test_scaffold_honors_connected_agent_identity(tmp_path):
    project = tmp_path / "connected"
    result = runner.invoke(app, ["init", str(project)])
    assert result.exit_code == 0
    assert 'agent_key=os.environ.get("KV_AGENT_KEY", "connected")' in (project / "agent.py").read_text()


def test_first_run_instructions_use_connected_identity(tmp_path):
    result = runner.invoke(app, ['init', str(tmp_path / 'newcomer')])
    assert result.exit_code == 0
    assert 'KV_AGENT_KEY in .env' in result.output
    assert '--repo-id <id>' not in result.output
    agent = (tmp_path / 'newcomer' / 'agent.py').read_text()
    assert 'This demo closes the task with task.error' in agent
    assert '.kyvvu/trace.jsonl' in agent


def test_online_scaffold_keeps_engine_environment_default(tmp_path):
    import ast

    project = tmp_path / "online"
    assert runner.invoke(app, ["init", str(project)]).exit_code == 0
    tree = ast.parse((project / "agent.py").read_text())
    # Execute just settings construction: importing the script would register
    # and run the demo against the platform.
    from kyvvu_engine import KyvvuSettings
    from dataclasses import replace
    import os

    namespace = {"KyvvuSettings": KyvvuSettings, "replace": replace, "os": os}
    for node in tree.body:
        if isinstance(node, ast.Assign) and any(isinstance(t, ast.Name) and t.id == "ONLINE" for t in node.targets):
            break
        if isinstance(node, (ast.Assign, ast.If)):
            exec(compile(ast.Module(body=[node], type_ignores=[]), "agent.py", "exec"), namespace)  # noqa: S102 - generated settings only
    assert namespace["settings"].environment == "production"


def test_init_explains_all_connect_variables(tmp_path):
    result = runner.invoke(app, ['init', str(tmp_path / 'four-variables')])
    assert result.exit_code == 0
    assert 'KV_API_KEY, KV_API_URL and KV_AGENT_KEY' in result.output
    assert 'KV_ENVIRONMENT=development' in result.output


def test_offline_scaffold_defaults_to_development(tmp_path, monkeypatch):
    import ast
    from dataclasses import replace
    import os

    from kyvvu_engine import KyvvuSettings

    project = tmp_path / 'offline'
    assert runner.invoke(app, ['init', str(project)]).exit_code == 0
    monkeypatch.chdir(project)
    tree = ast.parse((project / 'agent.py').read_text())
    captured = {}

    def construct(**kwargs):
        captured.update(kwargs)
        return object()

    from types import SimpleNamespace
    namespace = {'KyvvuSettings': KyvvuSettings, 'replace': replace, 'os': os,
                 'Kyvvu': construct, 'RiskClassification': SimpleNamespace(MINIMAL='minimal')}
    for node in tree.body:
        if isinstance(node, ast.FunctionDef):
            break
        if isinstance(node, (ast.Assign, ast.If)):
            exec(compile(ast.Module(body=[node], type_ignores=[]), 'agent.py', 'exec'), namespace)  # noqa: S102 - generated settings only
    assert captured['settings'].environment == 'development'
