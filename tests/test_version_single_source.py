"""Version single-source-of-truth contract.

Regression class this file exists to kill:

    "hunter --version says 0.11.0 but the repo is at 0.16.0"
    "hunter update claims 0.11.0 → 0.16.0 on a machine already at 0.16.0"

Root cause (5 Whys): the version was read from FOUR places, two of which used
``importlib.metadata.version("hunteros-harness")``. A stale ``*.dist-info`` left
behind by an older editable install reports the OLD version forever, so any
surface reading metadata lied about the running release.

The durable contract asserted here:
  * ``hunter.__version__`` mirrors ``pyproject.toml`` (canonical).
  * EVERY user-facing version accessor returns ``hunter.__version__``.
  * No user-facing accessor reads importlib.metadata for its own version.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _pyproject_version() -> str:
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    match = re.search(r'^version\s*=\s*"([^"]+)"', text, re.MULTILINE)
    assert match, "pyproject.toml must declare a version"
    return match.group(1)


def test_pyproject_and_module_version_agree() -> None:
    """The canonical version lives in pyproject.toml; __init__ mirrors it."""
    import hunter

    assert hunter.__version__ == _pyproject_version()


def test_all_version_accessors_agree() -> None:
    """Every surface must report the same version.

    A surface that disagrees is the bug: it means that surface is reading
    install metadata instead of the source version.
    """
    import hunter
    from hunter.cli.main import _version as cli_version
    from hunter.cli.update_core import _current_version as update_version
    from hunter.tui.app import _package_version as tui_version

    expected = hunter.__version__
    assert cli_version() == expected, "hunter --version"
    assert update_version() == expected, "hunter update"
    assert tui_version() == expected, "TUI header"


@pytest.mark.parametrize(
    "module_path,function_name",
    [
        ("hunter/cli/update_core.py", "_current_version"),
        ("hunter/tui/app.py", "_package_version"),
        ("hunter/cli/main.py", "_version"),
    ],
)
def test_version_accessor_does_not_read_import_metadata(
    module_path: str, function_name: str
) -> None:
    """Static guard: these accessors must not consult importlib.metadata.

    Reading metadata is legitimate for *other* packages (dependency checks)
    but never for our own version — that is what goes stale.
    """
    source = (ROOT / "src" / module_path).read_text(encoding="utf-8")
    match = re.search(
        rf"^def {function_name}\(.*?(?=^def |\Z)",
        source,
        re.MULTILINE | re.DOTALL,
    )
    assert match, f"{function_name} not found in {module_path}"
    body = match.group(0)
    assert "metadata.version" not in body, (
        f"{module_path}::{function_name} reads importlib.metadata for its own "
        "version — a stale dist-info will make it report an old release. "
        "Use `from hunter import __version__`."
    )
