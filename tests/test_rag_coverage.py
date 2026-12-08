from __future__ import annotations

import pytest

from hunter.workflow.rag import RagConfig, RagLoop
from hunter.tools.scope import ScopeSet


class _F:
    def __init__(self, endpoint):
        self.endpoint = endpoint
        self.id = "F-1"


def _loop(hosts, local_roots=()):
    scope = ScopeSet(allowed_hosts=frozenset(hosts), local_roots=local_roots)
    cfg = RagConfig(state_dir=__import__("pathlib").Path("/tmp/unused"),
                    target="https://a.example.com", scope=scope)
    return RagLoop(cfg)


def test_coverage_exhausted_when_host_touched():
    loop = _loop(["a.example.com"])
    cov = loop._coverage_status([], {"https://a.example.com/"})
    assert cov["exhausted"] is True
    assert cov["unhunted_hosts"] == []


def test_coverage_flags_untouched_host():
    loop = _loop(["a.example.com", "b.example.com"])
    cov = loop._coverage_status([], {"https://a.example.com/"})
    assert cov["exhausted"] is False
    assert cov["unhunted_hosts"] == ["b.example.com"]


def test_coverage_counts_finding_endpoints_as_touched():
    loop = _loop(["a.example.com"])
    cov = loop._coverage_status([_F("https://a.example.com/api/v1")], set())
    assert cov["exhausted"] is True
    assert cov["surfaces_known"] >= 1


def test_coverage_http_variant_counts():
    loop = _loop(["b.example.com"])
    cov = loop._coverage_status([], {"http://b.example.com/"})
    assert cov["exhausted"] is True


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q", "-p", "no:warnings"]))