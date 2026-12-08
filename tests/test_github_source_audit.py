from __future__ import annotations

from pathlib import Path

import pytest

from hunter.agent.prompts import _surface_hint
from hunter.tools.scope import ScopeSet
from hunter.workflow.rag import RagConfig, RagLoop, _local_scope


def _loop(target: str, hosts=("github.com",)) -> RagLoop:
    scope = ScopeSet(allowed_hosts=frozenset(hosts), name="t")
    return RagLoop(RagConfig(state_dir=Path("/tmp/unused"), target=target, scope=scope))


# ---- D: hint classification by URL shape (no global blocklist) -------------

def test_org_hint():
    h = _surface_hint("https://github.com/Shopify", None)
    assert "organization" in h
    assert "api.github.com" in h


def test_repo_hint():
    h = _surface_hint("https://github.com/Shopify/money", None)
    assert "repository" in h
    assert "git clone" in h
    assert "read_file" in h


def test_repo_deep_path_still_repo():
    h = _surface_hint("https://github.com/Shopify/money/blob/main/lib/money.rb", None)
    assert "repository" in h


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/login",
        "https://github.com/signup",
        "https://github.com/features/copilot",
        "https://github.com/events/github-copilot-day/2026-12",
        "https://github.com/password_reset",
        "https://github.com/marketplace",
    ],
)
def test_platform_pages_are_labelled_not_orgs(url):
    h = _surface_hint(url, None)
    assert "platform page" in h
    assert "organization" not in h


def test_non_github_host_gets_no_hint():
    # /login on a normal web target is legitimate surface — must stay unlabelled.
    assert _surface_hint("https://bitpay.com/login", None) == ""


def test_github_root_gets_no_hint():
    assert _surface_hint("https://github.com/", None) == ""


# ---- C: org detection ------------------------------------------------------

def test_seed_github_org_detected():
    assert _loop("https://github.com/Shopify")._seed_github_org() == "Shopify"


def test_seed_repo_is_not_org():
    assert _loop("https://github.com/Shopify/money")._seed_github_org() is None


def test_seed_non_github_is_not_org():
    assert _loop("https://bitpay.com")._seed_github_org() is None


# ---- C: discovery parsing (no network) -------------------------------------

def test_discovery_parses_and_skips_archived_forks(monkeypatch):
    loop = _loop("https://github.com/Shopify")
    payload = [
        {"full_name": "Shopify/good-one"},
        {"full_name": "Shopify/archived-one", "archived": True},
        {"full_name": "Shopify/fork-one", "fork": True},
        {"full_name": "Shopify/good-two"},
        {"name": "bare-name"},
    ]
    monkeypatch.setattr(loop, "_discover_github_repos", loop._discover_github_repos)
    import io, json as _json, urllib.request

    class _Resp(io.BytesIO):
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

    monkeypatch.setattr(
        urllib.request, "urlopen", lambda req, timeout=20: _Resp(_json.dumps(payload).encode())
    )
    repos = loop._discover_github_repos("Shopify", set())
    assert repos == ["https://github.com/Shopify/good-one", "https://github.com/Shopify/good-two"]


def test_discovery_network_failure_returns_empty(monkeypatch):
    loop = _loop("https://github.com/Shopify")
    import urllib.request

    def _boom(*a, **k):
        raise OSError("no network")

    monkeypatch.setattr(urllib.request, "urlopen", _boom)
    assert loop._discover_github_repos("Shopify", set()) == []


# ---- E: clone guard + local scope -----------------------------------------

def test_clone_returns_none_for_org_only():
    assert _loop("https://github.com/Shopify")._clone_github_repo("https://github.com/Shopify") is None


def test_clone_returns_none_for_other_host():
    assert _loop("https://github.com/S/a")._clone_github_repo("https://bitpay.com/x/y") is None


def test_clone_failure_is_graceful(monkeypatch):
    loop = _loop("https://github.com/Shopify")
    import subprocess

    class _P:
        returncode = 128
        stderr = "fatal: not found"

    monkeypatch.setattr(subprocess, "run", lambda *a, **k: _P())
    assert loop._clone_github_repo("https://github.com/Shopify/definitely-missing-xyz") is None


def test_local_scope_carries_parent_hosts():
    parent = ScopeSet(allowed_hosts=frozenset({"github.com"}), name="p",
                      exclude_hosts=frozenset({"evil.com"}))
    child = _local_scope("/tmp/audit-x", parent)
    assert child.local_roots == ("/tmp/audit-x",)
    assert child.allowed_hosts == parent.allowed_hosts
    assert child.exclude_hosts == parent.exclude_hosts
    assert child.name == "p+clone"


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q", "-p", "no:warnings"]))