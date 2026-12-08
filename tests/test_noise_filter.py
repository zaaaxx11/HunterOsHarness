from __future__ import annotations

from pathlib import Path

import pytest

from hunter.agent.tools_local import _is_noise_path


@pytest.mark.parametrize(
    "rel",
    [
        ".git/config",
        ".git/hooks/commit-msg.sample",
        "node_modules/left-pad/index.js",
        "vendor/lib.rb",
        "package-lock.json",
        "yarn.lock",
        "Gemfile.lock",
        "README.md",
        "LICENSE.md",
        "CHANGELOG.md",
        "assets/app.min.js",
        "dist/bundle.js",
        "__pycache__/x.pyc",
        "docs/guide.md",
    ],
)
def test_noise_paths_are_excluded(rel):
    assert _is_noise_path(Path(rel)) is True


@pytest.mark.parametrize(
    "rel",
    [
        "lib/money.rb",
        "src/index.ts",
        "app/models/user.py",
        "pkg/server.go",
        "contracts/Vault.sol",
        "examples/hydrogen/app/routes/_index.tsx",
    ],
)
def test_source_paths_are_kept(rel):
    assert _is_noise_path(Path(rel)) is False