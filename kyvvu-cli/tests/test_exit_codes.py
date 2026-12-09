"""Pin the shell contract independently of sibling packages."""
from kyvvu_cli import exit_codes


def test_exit_codes():
    assert {name: value for name, value in vars(exit_codes).items() if name.isupper()} == {
        "SUCCESS": 0, "ERROR": 1, "USAGE": 2, "BLOCKED": 3, "APPROVAL_REQUIRED": 4, "AUTH_REQUIRED": 5,
    }
