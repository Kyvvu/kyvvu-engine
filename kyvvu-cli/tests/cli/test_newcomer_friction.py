"""Copyable output and local diagnostics for the newcomer workflow."""

import io
from unittest.mock import patch

import pytest

from rich.console import Console
from typer.testing import CliRunner

from kyvvu_cli.main import app


def test_color_stream_has_a_real_file_descriptor(tmp_path):
    from kyvvu_cli.command_group import _ColorStream
    from kyvvu_cli.output import OutputOptions

    with (tmp_path / 'output').open('w') as stream:
        wrapped = _ColorStream(stream, OutputOptions())
        assert wrapped.fileno() == stream.fileno()


def test_closed_pipe_is_quiet():
    from kyvvu_cli.command_group import _ColorStream
    from kyvvu_cli.output import OutputOptions

    class ClosedPipe(io.StringIO):
        def write(self, text):
            raise BrokenPipeError()

        def flush(self):
            raise BrokenPipeError()

    stream = _ColorStream(ClosedPipe(), OutputOptions())
    assert stream.write('hello') == 5
    stream.flush()


def test_local_doctor_needs_no_login(tmp_path, monkeypatch):
    from kyvvu_cli.doctor import check_credential

    monkeypatch.chdir(tmp_path)
    check = check_credential('https://platform.kyvvu.com', project_env={})
    assert 'login' not in (check.remedy or '')


def test_doctor_reads_project_trace_destination(tmp_path, monkeypatch):
    import json

    monkeypatch.chdir(tmp_path)
    (tmp_path / '.env').write_text('KV_LOG_LOCATION=.kyvvu/trace.jsonl\n')
    result = CliRunner().invoke(app, ['--json', 'doctor'])
    checks = json.loads(result.stdout)['checks']
    sink = next(check for check in checks if check['name'] == 'Trace sink')
    assert sink['resolved'] == '.kyvvu/trace.jsonl'
    assert '.kyvvu/trace.jsonl' in sink['detail']


@pytest.mark.parametrize("key", ["my-agent-8a97a823f9c4", "agent-" + "a" * 100])
def test_agent_key_is_copyable_at_80_columns(monkeypatch, key):
    monkeypatch.setattr('kyvvu_cli.agents.console', Console(width=80))
    with patch('kyvvu_cli.agents.require_cli_session', return_value=('session', 'https://test')), \
         patch('kyvvu_cli.agents.api_get', return_value=[{
             'agent_key': key, 'agent_id': 'agent_3f9c2a1b7d4e8f60',
             'name': 'A long agent display name', 'environment': 'development',
         }]):
        result = CliRunner().invoke(app, ['agent', 'list'])
    assert result.exit_code == 0, result.output
    assert key in result.stdout


@pytest.mark.parametrize("path", ["manifests/operational/demo.yaml", "manifests/" + "a" * 90 + ".yaml"])
def test_manifest_file_is_readable_at_80_columns(monkeypatch, path):
    monkeypatch.setattr('kyvvu_cli.manifests.console', Console(width=80))

    def get(endpoint, **kwargs):
        if endpoint == '/api/v1/repos':
            return [{'id': 1, 'owner': 'Kyvvu', 'name': 'manifests'}]
        if endpoint.endswith('/read'):
            return {'files': [{'path': path}]}
        return {'manifest': {'name': 'Kyvvu Demo', 'policy_count': 2, 'valid': True}}

    with patch('kyvvu_cli.manifests.require_cli_session', return_value=('session', 'https://test')), \
         patch('kyvvu_cli.manifests.api_get', side_effect=get):
        result = CliRunner().invoke(app, ['manifest', 'list'])
    assert result.exit_code == 0, result.output
    rows = [line.split("│")[1:-1] for line in result.stdout.splitlines() if "│" in line]
    assert "".join(row[1].strip() for row in rows) == path
    assert max(map(len, result.stdout.splitlines())) <= 80


def test_missing_quoted_key_has_one_pair_of_quotes():
    with patch('kyvvu_cli.agents._fetch_agents', return_value=[]), \
         patch('kyvvu_cli.manifests.require_cli_session', return_value=('session', 'https://test')):
        result = CliRunner().invoke(app, [
            'agent', 'assign', '--agent-id', "'my-agent-8a97a823f9c4'", '--repo-id', '1', '--manifest', 'demo.yaml',
        ])
    assert result.exit_code == 1
    assert "key 'my-agent-8a97a823f9c4'" in result.output
    assert "''" not in result.output


def test_offline_evaluation_defaults_to_development(tmp_path):
    from kyvvu_cli.project_environment import project_evaluation_settings
    from kyvvu_engine import KyvvuSettings

    with project_evaluation_settings(tmp_path, default_environment='development'):
        assert KyvvuSettings().environment == 'development'
    assert KyvvuSettings().environment == 'production'


@pytest.mark.parametrize('location', [None, 'stdout', '.kyvvu/custom.jsonl', 'none'])
def test_doctor_describes_offline_scaffold_sink(tmp_path, monkeypatch, location):
    import json

    monkeypatch.chdir(tmp_path)
    runner = CliRunner()
    assert runner.invoke(app, ['init', 'my-agent']).exit_code == 0
    monkeypatch.chdir(tmp_path / 'my-agent')
    if location is not None:
        (tmp_path / 'my-agent/.env').write_text(f'KV_LOG_LOCATION={location}\n')
    result = runner.invoke(app, ['--json', 'doctor'])
    checks = json.loads(result.stdout)['checks']
    sink = next(check for check in checks if check['name'] == 'Trace sink')
    expected = '.kyvvu/trace.jsonl' if location is None else location
    assert sink['resolved'] == (None if expected == 'none' else expected)
    assert sink['incident_location'] == '.kyvvu/trace.incidents.jsonl'
    assert not any(check['name'] == 'Local trial' for check in checks)
    if location is None:
        assert '.kyvvu/trace.jsonl' in sink['detail']
        assert '.kyvvu/trace.incidents.jsonl' in sink['detail']
        assert 'printed' not in sink['detail']


def test_doctor_omits_trial_hint_without_opt_in(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    result = CliRunner().invoke(app, ['doctor'])
    assert 'Local trial' not in result.output
    assert '--record-trial' not in result.output


def test_doctor_reads_scaffold_defaults_without_running_agent(tmp_path, monkeypatch):
    from kyvvu_cli.doctor import check_trace_sink

    agent = tmp_path / 'agent.py'
    agent.write_text(
        'KYVVU_OFFLINE_DEFAULTS = {"log_location": "steps.jsonl", "incident_location": "findings.jsonl"}\n'
        'raise RuntimeError("doctor must not execute this")\n'
    )
    offline = check_trace_sink(None, project_env={}, project_dir=tmp_path)
    assert offline.data['resolved'] == 'steps.jsonl'
    assert offline.data['incident_location'] == 'findings.jsonl'
    explicit = check_trace_sink(None, project_dir=tmp_path, project_env={
        'KV_LOG_LOCATION': 'stdout', 'KV_INCIDENT_LOCATION': 'custom.jsonl',
    })
    assert explicit.data['resolved'] == 'stdout'
    assert explicit.data['incident_location'] == 'custom.jsonl'
    online = check_trace_sink('my-agent', project_dir=tmp_path, project_env={
        'KV_API_KEY': 'test-key', 'KV_API_URL': 'https://platform.example',
    })
    assert online.data['resolved'] == 'https://platform.example'
    assert online.data['incident_location'] is None


@pytest.mark.parametrize('source', [
    '', 'not valid Python!', 'KYVVU_OFFLINE_DEFAULTS = dangerous()',
    'KYVVU_OFFLINE_DEFAULTS = {"log_location": 123}',
])
def test_doctor_keeps_engine_defaults_for_other_agents(tmp_path, source):
    from kyvvu_cli.doctor import check_trace_sink

    (tmp_path / 'agent.py').write_text(source)
    check = check_trace_sink(None, project_env={}, project_dir=tmp_path)
    assert check.data['resolved'] == 'stdout'
