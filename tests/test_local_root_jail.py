from __future__ import annotations

import pytest

from hunter.engine.base import TargetSpec
from hunter.engine.llm import _local_root_of
from hunter.tools.scope import ScopeSet


def test_local_dir_root_comes_from_scope_not_url():
    """A local hunt is mounted on a loopback URL; the jail must be the directory.

    Using the URL put the jail at http://127.0.0.1:PORT/, so search_glob found
    0 hits on a 56-file clone and the audit reported "no surface".
    """
    t = TargetSpec(
        url="http://127.0.0.1:9999/",
        scope=ScopeSet(local_roots=("/tmp/audit-Shopify-money",),
                       allowed_hosts=frozenset({"github.com"})),
    )
    assert _local_root_of(t) == "/tmp/audit-Shopify-money"


def test_web_target_has_no_local_root():
    t = TargetSpec(url="https://github.com/Shopify/money",
                   scope=ScopeSet(allowed_hosts=frozenset({"github.com"})))
    assert _local_root_of(t) == ""


def test_notes_fallback():
    t = TargetSpec(url="http://127.0.0.1:1/", scope=ScopeSet(), notes={"local_root": "/tmp/x"})
    assert _local_root_of(t) == "/tmp/x"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q", "-p", "no:warnings"]))