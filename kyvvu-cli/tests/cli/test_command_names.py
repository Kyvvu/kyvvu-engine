"""The public command names, compatibility period, and output contract."""
from __future__ import annotations

import json
import re
from unittest.mock import patch

import pytest
import typer
from rich.text import Text
from typer.testing import CliRunner

from kyvvu_cli.main import app
from kyvvu_cli.__version__ import __version__

runner = CliRunner()

@pytest.fixture(autouse=True)
def isolated_config(tmp_path, monkeypatch):
    from kyvvu_cli import config
    monkeypatch.setattr(config, '_CONFIG_FILE', tmp_path / 'config.toml')
    monkeypatch.setattr('kyvvu_cli.main.cli_plugins', lambda: ())
    monkeypatch.setattr('kyvvu_cli.cli_plugins.cli_plugins', lambda: ())
    monkeypatch.setenv('KV_API_URL', 'http://127.0.0.1:1')
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.delenv('KV_API_KEY', raising=False)


RENAMES = [
    ('auth', 'login', 'auth.auth', ['--api-url', 'http://test', '--device-label', 'laptop']),
    ('list-agents', 'agent list', 'agents.list_agents', ['--environment', 'qa', '--include-inactive']),
    ('list-policies', 'policy list', 'policies.list_policies', ['--disabled']),
    ('list-manifests', 'manifest list', 'manifests.list_manifests', ['--repo-id', '1']),
    ('assign-manifest', 'agent assign', 'manifests.assign_manifest',
     ['--agent-id', 'agent_ab', '--repo-id', '1', '--manifest', 'policy.yaml']),
    ('list-assignments', 'agent assignments', 'manifests.list_assignments', ['--agent-id', 'agent_ab']),
    ('unassign-manifest', 'agent unassign', 'manifests.unassign_manifest', ['--assignment-id', '1']),
]


@pytest.mark.parametrize('old,new,target,options', RENAMES)
def test_names_call_same_handler_with_same_options(old, new, target, options):
    with patch('kyvvu_cli.' + target) as handler:
        current = runner.invoke(app, [*new.split(), *options])
        assert current.exit_code == 0, current.output
        expected = handler.call_args
        assert expected is not None
        handler.reset_mock()
        legacy = runner.invoke(app, [old, *options])
        assert legacy.exit_code == 0, legacy.output
        assert handler.call_args == expected
        assert legacy.stderr == (
            f"'kyvvu {old}' is now 'kyvvu {new}'. The old name goes in the next minor release.\n"
        )
        assert legacy.stdout == ''
    help_text = Text.from_ansi(runner.invoke(app, ['--help']).stdout).plain
    assert not re.search(r'│ ' + re.escape(old) + r'\s{2,}', help_text)


@pytest.mark.parametrize('validate', [False, True])
def test_manifest_schema_alias(validate, tmp_path):
    path = tmp_path / 'manifest.yaml'
    path.write_text('name: test\npolicies: []\n')
    new = ['manifest', 'validate', str(path)] if validate else ['manifest', 'schema']
    old = ['schema', 'manifest', '--validate', str(path)] if validate else ['schema', 'manifest']
    with patch('kyvvu_cli.documentation.schema_manifest') as handler:
        result = runner.invoke(app, new)
        assert result.exit_code == 0, result.output
        expected = handler.call_args
        result = runner.invoke(app, old)
        assert result.exit_code == 0, result.output
        assert handler.call_args == expected
        old_name = 'schema manifest --validate FILE' if validate else 'schema manifest'
        new_name = 'manifest validate FILE' if validate else 'manifest schema'
        assert result.stderr == (
            f"'kyvvu {old_name}' is now 'kyvvu {new_name}'. The old name goes in the next minor release.\n"
        )
    assert 'schema' not in runner.invoke(app, ['--help']).stdout


@pytest.mark.parametrize('args', [['--version'], ['version']])
def test_version_names(args):
    result = runner.invoke(app, args)
    assert result.exit_code == 0
    assert result.stdout == f'kyvvu {__version__}\n'


@pytest.mark.parametrize('command,module', [
    (['agent', 'list'], 'agents'), (['policy', 'list'], 'policies'),
    (['agent', 'assignments'], 'manifests'), (['manifest', 'list'], 'manifests'),
])
@pytest.mark.parametrize('prefix', [True, False])
@pytest.mark.parametrize('items', [[], [{'id': 1, 'name': 'test'}]])
def test_json_lists(command, module, prefix, items):
    # Manifest listing discovers files by repository; the other lists return items directly.
    responses = [items] if command != ['manifest', 'list'] or not items else [
        [{'id': 1, 'owner': 'test', 'name': 'repo'}], {'files': [{'path': 'a.yaml'}]},
        {'manifest': {'name': 'test', 'valid': True, 'policy_count': 2}},
    ]
    with patch(f'kyvvu_cli.{module}.require_cli_session', return_value=('test-token', 'https://test.invalid')), \
         patch(f'kyvvu_cli.{module}.api_get', side_effect=responses):
        args = ['--json', *command] if prefix else [*command, '--json']
        result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert isinstance(data, list)
    assert result.stderr == ''
    if command != ['manifest', 'list'] or not items:
        assert data == items
    else:
        assert data[0]['name'] == 'test'
        assert data[0]['repo_id'] == 1
        assert data[0]['path'] == 'a.yaml'


def test_whoami_json():
    with patch('kyvvu_cli.auth.require_cli_session', return_value=('test-token', 'https://test.invalid')), \
         patch('kyvvu_cli.auth.get_cli_auth', return_value={}), \
         patch('kyvvu_cli.auth.api_get', return_value={'email': 'user@example.com'}):
        result = runner.invoke(app, ['whoami', '--json'])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert data['email'] == 'user@example.com'
    assert {'api_url', 'status', 'log_location', 'incidents', 'policy_source'} <= data.keys()
    assert 'test-token' not in result.output


def test_integrations_json():
    result = runner.invoke(app, ['integrations', '--json'])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert 'harness_integrations' in data and 'framework_integrations' in data


@pytest.mark.parametrize('flags', [['-v'], ['-vv'], ['--verbose', '--verbose']])
def test_verbose_uses_stderr(flags):
    result = runner.invoke(app, ['version', *flags])
    assert result.exit_code == 0, result.output
    assert result.stdout == f'kyvvu {__version__}\n'
    assert result.stderr


def test_quiet_suppresses_notices_but_retains_errors():
    with patch('kyvvu_cli.agents.require_cli_session', side_effect=__import__('typer').Exit(1)):
        result = runner.invoke(app, ['list-agents', '-q', '-vv'])
    assert result.exit_code == 1
    assert result.stderr == ''
    with patch('kyvvu_cli.config.get_cli_auth', return_value={}):
        result = runner.invoke(app, ['agent', 'list', '--quiet'])
    assert result.exit_code == 5
    assert 'kyvvu login' in result.stderr


@pytest.mark.parametrize('args,env', [
    (['--no-color'], {'FORCE_COLOR': '1'}), ([], {'NO_COLOR': '', 'FORCE_COLOR': '1'}),
])
def test_no_color_applies_to_help(args, env):
    result = runner.invoke(app, [*args, '--help'], env=env)
    assert result.exit_code == 0
    assert '\x1b[' not in result.stdout


@pytest.mark.parametrize('command', [['doctor'], ['try']])
def test_existing_json_commands_accept_global_json(command, monkeypatch):
    if command == ['try']:
        # A provider with its own JSON flag, like the independently installed
        # decorator trial. The CLI alone must forward this native option.
        plugin = typer.Typer()

        @plugin.callback(invoke_without_command=True)
        def trial(json_output: bool = typer.Option(False, '--json')):
            typer.echo(json.dumps({'json': json_output}))

        monkeypatch.setattr(app, 'registered_groups', [g for g in app.registered_groups if g.name != 'try'])
        app.add_typer(plugin, name='try')
    result = runner.invoke(app, ['--json', *command])
    assert result.exit_code in (0, 1), result.output
    data = json.loads(result.stdout)
    assert isinstance(data, dict)
    if command == ['try']:
        assert data == {'json': True}


def test_quiet_filters_logs_and_verbose_adds_debug(monkeypatch):
    import logging

    def list_agents(**kwargs):
        log = logging.getLogger('kyvvu_cli.test')
        log.debug('debug detail')
        log.warning('warning detail')
        log.error('error detail')
        print('data')

    monkeypatch.setattr('kyvvu_cli.agents.list_agents', list_agents)
    quiet = runner.invoke(app, ['agent', 'list', '-q'])
    assert quiet.stdout == 'data\n'
    assert 'error detail' in quiet.stderr
    assert 'warning detail' not in quiet.stderr
    verbose = runner.invoke(app, ['agent', 'list', '-vv'])
    assert verbose.stdout == 'data\n'
    assert 'debug detail' in verbose.stderr
    normal = runner.invoke(app, ['agent', 'list'])
    assert 'debug detail' not in normal.stderr


@pytest.mark.parametrize('literal', ['--json', '-'])
def test_global_flags_do_not_consume_option_values_or_literal_arguments(literal):
    with patch('kyvvu_cli.auth.auth') as handler:
        result = runner.invoke(app, ['login', '--device-label', '--json', '--no-color'])
        assert result.exit_code == 0, result.output
        handler.assert_called_once_with(api_url=None, device_label='--json')
    with patch('kyvvu_cli.documentation.explain') as handler:
        result = runner.invoke(app, ['explain', '--', literal])
        assert result.exit_code == 0, result.output
        handler.assert_called_once_with(literal)


def test_no_color_applies_to_plugin_and_does_not_leak(monkeypatch):
    from rich.console import Console
    monkeypatch.delenv('NO_COLOR', raising=False)
    console = Console(force_terminal=True, color_system="standard", no_color=False)
    monkeypatch.setattr('kyvvu_cli.agents.list_agents', lambda **kwargs: console.print('[red]data[/red]'))
    plain = runner.invoke(app, ['agent', 'list', '--no-color'])
    assert plain.stdout == 'data\n'
    colored = runner.invoke(app, ['agent', 'list'])
    assert '\x1b[' in colored.stdout


def test_init_and_assignment_messages_use_stderr(tmp_path):
    result = runner.invoke(app, ['init', str(tmp_path / 'project')])
    assert result.exit_code == 0, result.output
    assert result.stdout == ''
    assert 'Created' in result.stderr
    with patch('kyvvu_cli.manifests.require_cli_session', return_value=('test-token', 'https://test.invalid')), \
         patch('kyvvu_cli.manifests.api_delete'):
        result = runner.invoke(app, ['agent', 'unassign', '--assignment-id', '1', '-q'])
    assert result.exit_code == 0, result.output
    assert result.stdout == result.stderr == ''


@pytest.mark.parametrize('cluster', ['-vq', '-qv', '-vvq'])
@pytest.mark.parametrize('prefix', [True, False])
def test_short_global_clusters(cluster, prefix):
    args = [cluster, 'version'] if prefix else ['version', cluster]
    result = runner.invoke(app, args)
    assert result.exit_code == 0, result.output
    assert result.stdout == f'kyvvu {__version__}\n'
    assert result.stderr == ''


@pytest.fixture
def collision_plugin(monkeypatch):
    plugin = typer.Typer()

    @plugin.callback(invoke_without_command=True)
    def run(ctx: typer.Context, local_v: bool = typer.Option(False, '-v'),
            value: str = typer.Option('', '--json', '-o', '-out'),
            pair: tuple[str, str] = typer.Option(('', ''), '--pair', '-p')):
        typer.echo(json.dumps({'v': local_v, 'value': value,
                               'quiet': ctx.meta.get('kyvvu.quiet'),
                               'verbosity': ctx.meta.get('kyvvu.verbosity'), 'pair': pair}))

    monkeypatch.setattr(app, 'registered_groups', list(app.registered_groups))
    app.add_typer(plugin, name='collision')


@pytest.mark.parametrize('flags,expected', [
    (['-v'], {'v': True, 'value': ''}),
    (['--json', 'file'], {'v': False, 'value': 'file'}),
    (['--json=file'], {'v': False, 'value': 'file'}),
    (['-vofile'], {'v': True, 'value': 'file'}),
    (['-qvo', '--json'], {'v': True, 'value': '--json'}),
    (['-qvofile=value'], {'v': True, 'value': 'file=value'}),
    (['-ovq'], {'v': False, 'value': 'vq'}),
    (['-o', '-vq'], {'v': False, 'value': '-vq'}),
    (['-out', 'file'], {'v': False, 'value': 'file'}),
    (['-out', '-q'], {'v': False, 'value': '-q'}),
    (['--pair', '-q', '--json'], {'pair': ['-q', '--json']}),
    (['-pfirst', '-q'], {'pair': ['first', '-q']}),
])
def test_plugin_owns_options_and_cluster_values(collision_plugin, flags, expected):
    result = runner.invoke(app, ['collision', *flags])
    assert result.exit_code == 0, result.output
    data = json.loads(result.stdout)
    assert {key: data[key] for key in expected} == expected


def test_global_json_is_not_forwarded_to_string_option(collision_plugin):
    result = runner.invoke(app, ['--json', 'collision'])
    assert result.exit_code == 0, result.output
    assert json.loads(result.stdout)['value'] == ''


def test_plugin_can_read_output_contract_without_cli_import(collision_plugin):
    for flags, quiet, verbosity in [(['-q', '-vv'], True, 2), ([], False, 0)]:
        result = runner.invoke(app, [*flags, 'collision'])
        assert result.exit_code == 0, result.output
        data = json.loads(result.stdout)
        assert data['quiet'] is quiet
        assert data['verbosity'] == verbosity


def test_single_dash_remains_a_positional_argument():
    with patch('kyvvu_cli.documentation.explain') as handler:
        result = runner.invoke(app, ['explain', '-'])
        assert result.exit_code == 0, result.output
        handler.assert_called_once_with('-')
