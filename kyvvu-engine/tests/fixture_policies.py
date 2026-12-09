"""Independent policy content for runner identity and path-history tests."""
from pathlib import Path

from kyvvu_engine import load_manifest_policies


def load_fixture_policies():
    return load_manifest_policies(Path(__file__).parent / "fixtures/manifests/owasp-agentic-default.yaml")
