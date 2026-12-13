"""Client release range supported by the CLI scaffold.

``SDK_VERSION`` is written by ``scripts/bump-version.sh`` from VERSIONS and
checked by ``make version-check``: the scaffold asks for the client of the
release set this CLI ships in. It stays a literal because the docs tooling
loads this file on its own, without the package installed.
"""

SDK_VERSION = "2.0.1"
SDK_REQUIREMENT = f"kyvvu>={SDK_VERSION},<{int(SDK_VERSION.split('.')[0]) + 1}.0.0"
