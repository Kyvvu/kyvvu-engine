"""Local platform used to check integration trace privacy at the HTTP boundary."""
from __future__ import annotations

import http.server
import json
import threading
from typing import Any, Self

from kyvvu_engine import chain_entry_hash

MARKER = "private-payload-1065"
AGENT_ID = "agent_privacy_test"


class TracePlatform:
    """New-agent responses with an observable batch endpoint; no external traffic."""

    def __init__(self) -> None:
        self.policies: list[dict[str, Any]] = []
        self.batches: list[dict[str, Any]] = []
        self.incidents: list[dict[str, Any]] = []
        self.log_payloads: str | None = "metadata_only"
        self.policy_status = 200
        self.include_policy_privacy = True
        platform = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                headers = {"X-Kyvvu-Agent-Id": AGENT_ID}
                if platform.log_payloads is not None and platform.include_policy_privacy:
                    headers["X-Kyvvu-Log-Payloads"] = platform.log_payloads
                self.reply(platform.policies, headers, status=platform.policy_status)

            def do_POST(self) -> None:
                body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                if self.path.endswith('/logs/batch'):
                    platform.batches.append(body)
                    steps = body['steps']
                    self.reply({'steps_logged': len(steps), 'hash_tail': steps[-1].get('hash')}, status=201)
                elif self.path.endswith('/incidents'):
                    platform.incidents.append(body)
                    self.reply({}, status=201)
                else:
                    self.reply({'agent_id': AGENT_ID, **({'log_payloads': platform.log_payloads} if platform.log_payloads else {})})

            def reply(self, body: object, headers: dict[str, str] | None = None, *, status: int = 200) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(data)))
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args: Any) -> None:
                pass

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f'http://127.0.0.1:{self.server.server_port}'

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *args: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def configure(self, monkeypatch: Any, tmp_path: Any, full: bool) -> None:
        monkeypatch.setenv('KV_API_URL', self.url)
        monkeypatch.setenv('KV_API_KEY', 'KvKey-privacy-test')
        monkeypatch.setenv('KV_AGENT_KEY', 'privacy-test')
        monkeypatch.setattr('kyvvu_engine.io.platform._cache_path', lambda name: tmp_path / f'{name}.json')
        monkeypatch.delenv('KV_POLICY_FILE', raising=False)
        monkeypatch.delenv('KV_LOG_LOCATION', raising=False)
        monkeypatch.delenv('KV_LOG_PAYLOADS', raising=False)
        if full:
            monkeypatch.setenv('KV_LOG_PAYLOADS', 'full')

    def assert_trace(self, *, full: bool, kinds: list[str], evaluated: bool = True) -> None:
        assert self.batches, 'the integration must send a trace'
        assert (MARKER in json.dumps(self.batches)) is full
        steps = [step for batch in self.batches for step in batch['steps']]
        assert [step['kind'] for step in steps] == kinds
        previous: str | None = None
        for batch in self.batches:
            for step in batch['steps']:
                assert 'hash' in step
                assert step['hash'] == chain_entry_hash(
                    batch['agent_id'], batch['task_id'], step['seq'], step.get('input'), previous,
                )
                previous = step['hash']
                if step['kind'].startswith('step.'):
                    if evaluated:
                        assert step['meta']['kyvvu.eval']['policies'] == []
                    if not full:
                        assert step.get('input', {}).get('redacted') or step.get('output', {}).get('redacted')
