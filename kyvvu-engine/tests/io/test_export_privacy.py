"""Privacy decisions apply to the actual HTTP body, including queued reports."""
import json
from threading import Event

import pytest
from conformance.trace_privacy import AGENT_ID, MARKER, TracePlatform

from kyvvu_engine import Behavior, KyvvuRunner, KyvvuSettings
from kyvvu_engine.io.disk_cache import PolicyCacheEnvelope, write_policy_cache
from tests._lifecycle import start_task


def record_task(runner, *, name="model", **fields):
    start_task(runner, "privacy-task", agent_id=AGENT_ID)
    runner.record(Behavior(agent_id=AGENT_ID, task_id="privacy-task", kind="step.model",
                           action_id="private-action", step_name=name, **fields, input={"prompt": MARKER}, output={"text": MARKER}))
    runner.end_task("privacy-task")


@pytest.mark.parametrize("setting", ["full", "metadata_only"])
def test_queued_steps_use_registration_setting(monkeypatch, tmp_path, setting):
    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        runner = KyvvuRunner(log_location=platform.url)
        release = Event()
        runner._submit_report(lambda: release.wait(5))
        try:
            record_task(runner)
            runner.settings.apply_platform_log_payloads(setting)
            release.set()
            assert runner.flush()
            platform.assert_trace(full=setting == "full", kinds=["task.start", "step.model"], evaluated=False)
        finally:
            release.set()
            runner.stop()


@pytest.mark.parametrize("status,setting", [(503, None), (200, None), (200, "metadata_only"), (200, "full")])
def test_record_without_registration_resolves_privacy(monkeypatch, tmp_path, status, setting):
    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        platform.policy_status, platform.log_payloads = status, setting
        runner = KyvvuRunner(log_location=platform.url)
        try:
            record_task(runner)
            assert runner.flush()
            platform.assert_trace(full=setting == "full", kinds=["task.start", "step.model"], evaluated=False)
        finally:
            runner.stop()


def test_input_derived_step_name_is_private(monkeypatch, tmp_path):
    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        runner = KyvvuRunner(log_location=platform.url)
        runner.settings.apply_platform_log_payloads("metadata_only")
        try:
            record_task(runner, name=MARKER)
            assert runner.flush()
            platform.assert_trace(full=False, kinds=["task.start", "step.model"], evaluated=False)
        finally:
            runner.stop()


@pytest.mark.parametrize("age", [0, 100000])
def test_cache_cannot_undo_registration_privacy(monkeypatch, tmp_path, age):
    import time

    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        path = tmp_path / "policies.json"
        write_policy_cache(str(path), PolicyCacheEnvelope(
            policies=[], written_at=time.time() - age, log_payloads="full",
            agent_key="privacy-test", api_url=platform.url,
        ))
        settings = KyvvuSettings(policy_cache_path=str(path), log_location=platform.url)
        runner = KyvvuRunner(settings=settings)
        try:
            settings.apply_platform_log_payloads("metadata_only")
            runner._try_disk_cache_fallback()
            record_task(runner)
            assert runner.flush()
            platform.assert_trace(full=False, kinds=["task.start", "step.model"], evaluated=False)
        finally:
            runner.stop()


@pytest.mark.parametrize('setting', ['metadata_only', 'full'])
def test_reports_wait_for_inflight_registration(monkeypatch, tmp_path, setting):
    from concurrent.futures import ThreadPoolExecutor

    from kyvvu_engine import AgentProfile, PlatformClient

    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        platform.log_payloads = setting
        platform.policy_status = 503
        settings = KyvvuSettings()
        connection = PlatformClient(settings)
        runner = KyvvuRunner(settings=settings, platform=connection)
        entered, release = Event(), Event()
        register = connection._register_agent_http

        def delayed(body):
            entered.set()
            assert release.wait(5)
            return register(body)

        monkeypatch.setattr(connection, '_register_agent_http', delayed)
        try:
            with ThreadPoolExecutor() as pool:
                pending = pool.submit(connection.register_agent, AgentProfile(name='Delayed'))
                assert entered.wait(2)
                record_task(runner)
                from kyvvu_engine.schemas import EvalResult, PolicyResult

                runner._maybe_report_incident(
                    Behavior(agent_id=AGENT_ID, task_id='privacy-task', kind='step.model', step_name=MARKER),
                    EvalResult(action='warn', risk_score=0.1, policies=[
                        PolicyResult(policy_id=1, name='private', severity='low', violated=True, violation_details={'value': MARKER}),
                    ]),
                )
                assert not release.wait(0.1)
                assert not platform.batches
                assert not platform.incidents
                release.set()
                pending.result(timeout=3)
            assert runner.flush()
            platform.assert_trace(full=setting == 'full', kinds=['task.start', 'step.model'], evaluated=False)
            assert len(platform.incidents) == 1
            assert (MARKER in json.dumps(platform.incidents)) is (setting == 'full')
            if setting == 'full':
                assert platform.incidents[0]['violations'][0]['details'] == {'value': MARKER}
        finally:
            release.set()
            runner.stop()


def test_failed_registration_and_policy_fetch_fail_private(monkeypatch, tmp_path):
    from kyvvu_engine import AgentProfile, PlatformClient

    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        platform.policy_status = 503
        settings = KyvvuSettings()
        connection = PlatformClient(settings)
        runner = KyvvuRunner(settings=settings, platform=connection)

        def fail(body):
            raise PlatformClient.APIError('registration unavailable')

        monkeypatch.setattr(connection, '_register_agent_http', fail)
        try:
            with pytest.raises(PlatformClient.APIError):
                connection.register_agent(AgentProfile(name='Unavailable'))
            record_task(runner)
            runner.report_incident({'agent_id': AGENT_ID, 'violations': [{'details': {'value': MARKER}}]})
            assert runner.flush()
            platform.assert_trace(full=False, kinds=['task.start', 'step.model'], evaluated=False)
            assert len(platform.incidents) == 1
            assert MARKER not in json.dumps(platform.incidents)
        finally:
            runner.stop()


def test_rejected_empty_cache_does_not_resolve_privacy(monkeypatch, tmp_path):
    import time

    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        platform.policy_status = 503
        path = tmp_path / 'cache.json'
        write_policy_cache(str(path), PolicyCacheEnvelope(
            policies=[], written_at=time.time(), log_payloads='full',
            api_url=platform.url, agent_key='privacy-test',
        ))
        runner = KyvvuRunner(policy_cache_path=str(path))
        try:
            runner._try_disk_cache_fallback(require_nonempty=True)
            record_task(runner)
            assert runner.flush()
            platform.assert_trace(full=False, kinds=['task.start', 'step.model'], evaluated=False)
        finally:
            runner.stop()


def test_304_cannot_restore_an_old_payload_setting(monkeypatch, tmp_path):
    import time

    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        platform.policy_status = 304
        platform.include_policy_privacy = False
        path = tmp_path / 'cache.json'
        write_policy_cache(str(path), PolicyCacheEnvelope(
            policies=[], written_at=time.time() - 10, log_payloads='full', etag='"cached"',
            api_url=platform.url, agent_key='privacy-test',
        ))
        runner = KyvvuRunner(policy_cache_path=str(path))
        try:
            runner.settings.apply_platform_log_payloads('metadata_only')
            runner.fetch_policies()
            record_task(runner)
            assert runner.flush()
            platform.assert_trace(full=False, kinds=['task.start', 'step.model'], evaluated=False)
        finally:
            runner.stop()



def test_user_metadata_is_private(monkeypatch, tmp_path):
    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        runner = KyvvuRunner()
        try:
            record_task(runner, meta={'customer': MARKER})
            assert runner.flush()
            platform.assert_trace(full=False, kinds=['task.start', 'step.model'], evaluated=False)
        finally:
            runner.stop()


@pytest.mark.parametrize('setting', ['full', 'metadata_only'])
@pytest.mark.parametrize('destination', ['stdout', 'file'])
def test_remote_incident_setting_does_not_change_local_traces(monkeypatch, tmp_path, capsys, setting, destination):
    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        platform.log_payloads = setting
        path = tmp_path / 'trace.jsonl'
        runner = KyvvuRunner(log_location='stdout' if destination == 'stdout' else str(path),
                             incident_location=platform.url)
        try:
            runner.report_incident({'agent_id': AGENT_ID, 'violations': [{'details': {'value': MARKER}}]})
            assert runner.flush()
            assert (MARKER in json.dumps(platform.incidents)) is (setting == 'full')
            record_task(runner)
            local = capsys.readouterr().out if destination == 'stdout' else path.read_text()
            assert MARKER in local
            assert runner.settings.log_payloads == 'full'
        finally:
            runner.stop()


def test_platform_privacy_supersedes_a_cache_with_a_future_clock(monkeypatch, tmp_path):
    import time

    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        path = tmp_path / 'future-cache.json'
        write_policy_cache(str(path), PolicyCacheEnvelope(
            policies=[], written_at=time.time() + 3600, log_payloads='full',
            api_url=platform.url, agent_key='privacy-test',
        ))
        runner = KyvvuRunner(policy_cache_path=str(path))
        try:
            runner._try_disk_cache_fallback()
            runner.fetch_policies()
            record_task(runner)
            assert runner.flush()
            platform.assert_trace(full=False, kinds=['task.start', 'step.model'], evaluated=False)
        finally:
            runner.stop()


def test_a_completed_policy_fetch_cannot_reapply_over_a_new_registration(monkeypatch, tmp_path):
    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        platform.log_payloads = 'full'
        runner = KyvvuRunner()
        connection = runner._platform
        fetch = connection.fetch_policies

        def fetch_then_register():
            fetched = fetch()
            runner.settings.apply_platform_log_payloads('metadata_only')
            return fetched

        monkeypatch.setattr(connection, 'fetch_policies', fetch_then_register)
        try:
            runner.fetch_policies()
            record_task(runner)
            assert runner.flush()
            platform.assert_trace(full=False, kinds=['task.start', 'step.model'], evaluated=False)
        finally:
            runner.stop()


def test_model_usage_counts_remain_structural_metadata(monkeypatch, tmp_path):
    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        runner = KyvvuRunner()
        counts = {'input_tokens': 3, 'output_tokens': 4, 'total_tokens': 7,
                  'cache_read_tokens': 5, 'cache_creation_tokens': 6}
        try:
            record_task(runner, properties={'model': 'example-model', 'usage': {**counts, 'customer': MARKER}})
            assert runner.flush()
            platform.assert_trace(full=False, kinds=['task.start', 'step.model'], evaluated=False)
            properties = platform.batches[0]['steps'][1]['properties']
            assert properties == {'usage': counts}
        finally:
            runner.stop()


@pytest.mark.parametrize('properties', [
    {'provider': {'nested': MARKER}},
    {'usage': {'input_tokens': MARKER, 'output_tokens': -1, 'total_tokens': True}},
    {'target': {'mcp_server': 'https://example.com/' + MARKER}},
    {'tool_name': MARKER, 'model': MARKER},
    {'kind': MARKER, 'message': {'channel': {'text': MARKER}}},
])
def test_property_schema_rejects_payload_values(monkeypatch, tmp_path, properties):
    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        runner = KyvvuRunner()
        runner.settings.apply_platform_log_payloads('metadata_only')
        try:
            record_task(runner, name=MARKER, properties=properties)
            assert runner.flush()
            platform.assert_trace(full=False, kinds=['task.start', 'step.model'], evaluated=False)
            step = platform.batches[0]['steps'][1]
            assert step['step_name'] == 'step.model'
            assert step['properties'] == {}
        finally:
            runner.stop()


@pytest.mark.parametrize('decision', [MARKER, {'text': MARKER}, 'pass', 'deny'])
def test_gate_decision_schema_at_http_boundary(monkeypatch, tmp_path, decision):
    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        runner = KyvvuRunner()
        runner.settings.apply_platform_log_payloads('metadata_only')
        try:
            start_task(runner, 'privacy-task', agent_id=AGENT_ID)
            runner.record(Behavior(agent_id=AGENT_ID, task_id='privacy-task', kind='step.gate',
                                   action_id='gate', step_name=MARKER, output={'decision': decision}))
            runner.end_task('privacy-task')
            assert runner.flush()
            assert MARKER not in json.dumps(platform.batches)
            output = platform.batches[0]['steps'][1]['output']
            if decision in ('pass', 'deny'):
                assert output['decision'] == decision
            else:
                assert 'decision' not in output
        finally:
            runner.stop()


@pytest.mark.parametrize('wake', ['deadline', 'flush', 'stop', 'exit'])
def test_unresolved_reports_have_a_deadline_and_wake_on_drain(monkeypatch, tmp_path, wake):
    import time

    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        settings = KyvvuSettings()
        settings.payloads_resolution_timeout_seconds = 0.05 if wake == 'deadline' else 60
        platform.policy_status = 503
        runner = KyvvuRunner(settings=settings)
        try:
            with settings._registration_resolution():
                record_task(runner)
                if wake == 'deadline':
                    end = time.monotonic() + 1
                    while not platform.batches and time.monotonic() < end:
                        time.sleep(0.01)
                    assert platform.batches
                elif wake == 'stop':
                    runner.stop()
                elif wake == 'exit':
                    runner._exit_flush_hook()
                else:
                    assert runner.flush(timeout=1)
                assert runner.flush(timeout=1)
                platform.assert_trace(full=False, kinds=['task.start', 'step.model'], evaluated=False)
        finally:
            runner.stop()


def test_unresolved_byte_overflow_stays_private_after_full_resolution(monkeypatch, tmp_path):
    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        settings = KyvvuSettings()
        settings.report_raw_max_bytes = 16
        runner = KyvvuRunner(settings=settings)
        release = Event()
        runner._submit_report(lambda: release.wait(5))
        try:
            record_task(runner)
            settings.apply_platform_log_payloads('full')
            release.set()
            assert runner.flush()
            platform.assert_trace(full=False, kinds=['task.start', 'step.model'], evaluated=False)
        finally:
            release.set()
            runner.stop()


def test_resolved_private_reports_never_deepcopy_raw_steps(monkeypatch, tmp_path):
    original = Behavior.model_copy

    def no_raw_copy(self, **kwargs):
        if kwargs.get('deep'):
            assert MARKER not in self.model_dump_json()
        return original(self, **kwargs)

    monkeypatch.setattr(Behavior, 'model_copy', no_raw_copy)
    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        runner = KyvvuRunner()
        runner.settings.apply_platform_log_payloads('metadata_only')
        try:
            record_task(runner)
            assert runner.flush()
            assert runner.report_status().delivered == 1
            platform.assert_trace(full=False, kinds=['task.start', 'step.model'], evaluated=False)
        finally:
            runner.stop()


def test_full_queue_refuses_reports_before_copying(monkeypatch, tmp_path):
    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, True)
        runner = KyvvuRunner(settings=KyvvuSettings(report_queue_size=1))
        entered, release = Event(), Event()

        def hold():
            entered.set()
            release.wait(5)

        runner._submit_report(hold)
        assert entered.wait(1)
        runner._submit_report(lambda: True)
        original = Behavior.model_copy

        def no_deep_copy(self, **kwargs):
            assert not kwargs.get('deep'), 'a refused report must never copy payloads'
            return original(self, **kwargs)

        try:
            with monkeypatch.context() as patch:
                patch.setattr(Behavior, 'model_copy', no_deep_copy)
                record_task(runner)
            assert runner.report_status().dropped == 1
            release.set()
            assert runner.flush()
            assert not platform.batches
        finally:
            release.set()
            runner.stop()


def test_registry_names_and_valid_schema_leaves_survive(monkeypatch, tmp_path):
    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        runner = KyvvuRunner(settings=KyvvuSettings(declared_tools=['registered-tool']))
        runner.settings.apply_platform_log_payloads('metadata_only')
        try:
            record_task(runner, name='registered-tool', properties={
                'tool_name': 'registered-tool', 'provider': 'anthropic',
                'usage': {'input_tokens': 0, 'output_tokens': 2**53 - 1},
                'task': {'duration_ms': 1.5, 'step_count': 2},
            })
            assert runner.flush()
            platform.assert_trace(full=False, kinds=['task.start', 'step.model'], evaluated=False)
            step = platform.batches[0]['steps'][1]
            assert step['step_name'] == 'registered-tool'
            assert step['properties'] == {
                'tool_name': 'registered-tool', 'provider': 'anthropic',
                'usage': {'input_tokens': 0, 'output_tokens': 2**53 - 1},
                'task': {'duration_ms': 1.5, 'step_count': 2},
            }
        finally:
            runner.stop()


def test_resolved_private_export_buffer_has_no_raw_payload(monkeypatch, tmp_path):
    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        runner = KyvvuRunner()
        runner.settings.apply_platform_log_payloads('metadata_only')
        try:
            start_task(runner, 'privacy-task', agent_id=AGENT_ID)
            runner.record(Behavior(agent_id=AGENT_ID, task_id='privacy-task', kind='step.model',
                                   action_id='private-action', step_name=MARKER,
                                   input={'prompt': MARKER}, output={'text': MARKER}))
            assert MARKER not in ''.join(step.model_dump_json() for step in runner._task_buffers['privacy-task'])
            runner.end_task('privacy-task')
            assert runner.flush()
            platform.assert_trace(full=False, kinds=['task.start', 'step.model'], evaluated=False)
        finally:
            runner.stop()


def test_unresolved_incident_byte_overflow_is_always_private(monkeypatch, tmp_path):
    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        runner = KyvvuRunner(settings=KyvvuSettings(report_raw_max_bytes=16))
        release = Event()
        runner._submit_report(lambda: release.wait(5))
        try:
            runner.report_incident({'agent_id': AGENT_ID, 'violations': [{'details': {'value': MARKER}}]})
            runner.settings.apply_platform_log_payloads('full')
            release.set()
            assert runner.flush()
            assert platform.incidents
            assert MARKER not in json.dumps(platform.incidents)
        finally:
            release.set()
            runner.stop()


def test_unresolved_export_buffer_respects_byte_budget_before_end_task(monkeypatch, tmp_path):
    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        runner = KyvvuRunner(settings=KyvvuSettings(report_raw_max_bytes=16))
        try:
            start_task(runner, 'privacy-task', agent_id=AGENT_ID)
            runner.record(Behavior(agent_id=AGENT_ID, task_id='privacy-task', kind='step.model',
                                   action_id='private-action', step_name=MARKER,
                                   input={'prompt': MARKER}, output={'text': MARKER}))
            assert MARKER not in ''.join(step.model_dump_json() for step in runner._task_buffers['privacy-task'])
            runner.settings.apply_platform_log_payloads('full')
            runner.end_task('privacy-task')
            assert runner.flush()
            platform.assert_trace(full=False, kinds=['task.start', 'step.model'], evaluated=False)
        finally:
            runner.stop()


def test_sidecar_record_redacts_gate_and_property_markers(monkeypatch, tmp_path):
    from fastapi.testclient import TestClient

    from kyvvu_engine.serve.app import create_app

    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        app = create_app(policies=[], log_location=platform.url, sweep_enabled=False)
        with TestClient(app) as client:
            for step in [
                {'kind': 'task.start', 'step_name': 'task.start'},
                {'kind': 'step.gate', 'step_name': MARKER, 'action_id': 'gate',
                 'properties': {'kind': MARKER, 'tool_name': MARKER},
                 'output': {'decision': MARKER}},
            ]:
                response = client.post('/record', json={'step': {
                    'agent_id': AGENT_ID, 'task_id': 'privacy-task', **step,
                }})
                assert response.status_code == 200, response.text
            response = client.post('/end_task', json={'task_id': 'privacy-task', 'agent_id': AGENT_ID})
            assert response.status_code == 200, response.text
            assert app.state.kyvvu_runner.flush()
            assert platform.batches
            assert MARKER not in json.dumps(platform.batches)
            assert 'decision' not in platform.batches[0]['steps'][1]['output']


def test_raw_budget_is_shared_across_reports_and_released_after_delivery(monkeypatch, tmp_path):
    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        runner = KyvvuRunner(settings=KyvvuSettings(report_raw_max_bytes=14000))
        entered, release = Event(), Event()

        def hold():
            entered.set()
            release.wait(5)

        runner._submit_report(hold)
        assert entered.wait(1)
        try:
            for task in ['first', 'second']:
                start_task(runner, task, agent_id=AGENT_ID)
                runner.record(Behavior(agent_id=AGENT_ID, task_id=task, kind='step.model',
                                       action_id='action', step_name='model',
                                       input={'prompt': MARKER + 'x' * 6000}, output={'text': MARKER}))
                runner.end_task(task)
            assert 0 < runner._raw_report_bytes <= 14000
            runner.settings.apply_platform_log_payloads('full')
            release.set()
            assert runner.flush()
            assert len(platform.batches) == 2
            assert MARKER in json.dumps(platform.batches[0])
            assert MARKER not in json.dumps(platform.batches[1])
            assert runner._raw_report_bytes == 0
        finally:
            release.set()
            runner.stop()


def test_flush_fallback_keeps_all_held_reports_private_after_late_registration(monkeypatch, tmp_path):
    with TracePlatform() as platform:
        platform.configure(monkeypatch, tmp_path, False)
        runner = KyvvuRunner()
        entered, release = Event(), Event()

        def hold():
            entered.set()
            release.wait(5)

        runner._submit_report(hold)
        assert entered.wait(1)
        try:
            with runner.settings._registration_resolution():
                record_task(runner)
                runner.report_incident({'agent_id': AGENT_ID, 'violations': [{'details': {'value': MARKER}}]})
                assert not runner.flush(timeout=0)
                runner.settings.apply_platform_log_payloads('full')
                release.set()
                assert runner.flush()
            platform.assert_trace(full=False, kinds=['task.start', 'step.model'], evaluated=False)
            assert platform.incidents
            assert platform.incidents[0]['violations'][0]['details'] == {'value': {'redacted': True}}
            assert runner._raw_report_bytes == 0
        finally:
            release.set()
            runner.stop()


def test_trusted_step_identity_is_local_and_bound_to_the_name():
    from kyvvu_engine import Behavior, build_step_dicts

    step = Behavior(agent_id="agent", task_id="names", kind="step.model", step_name="developer")
    trusted = step.with_trusted_step_name("developer")
    assert build_step_dicts([trusted.model_copy(update={"output": {"text": "private"}})],
                            redaction="metadata_only")[0]["step_name"] == "developer"
    assert build_step_dicts([trusted.model_copy(update={"step_name": "private"})],
                            redaction="metadata_only")[0]["step_name"] == "step.model"
    assert build_step_dicts([Behavior.model_validate(trusted.model_dump())],
                            redaction="metadata_only")[0]["step_name"] == "step.model"


def test_private_trace_keeps_registration_tool_identity(tmp_path):
    import json

    from kyvvu_engine import Behavior, EvalContext, KyvvuRunner

    trace = tmp_path / "registration.jsonl"
    runner = KyvvuRunner(policies=[], log_location=str(trace), log_payloads="metadata_only")
    try:
        runner.evaluate_registration({"declared_tools": ["read_faq"]}, EvalContext(agent_id="agent"))
        runner.record(Behavior(agent_id="agent", task_id="names", kind="task.start", step_name="task.start"))
        for index, name in enumerate(("read_faq", "input-derived")):
            runner.record(Behavior(agent_id="agent", task_id="names", kind="step.model", step_name=name,
                                   action_id=f"action-{index}", output={}))
        runner.end_task("names")
        assert runner.flush()
        names = [json.loads(line)["step_name"] for line in trace.read_text().splitlines()]
        assert names == ["task.start", "read_faq", "step.model"]
    finally:
        runner.stop()
