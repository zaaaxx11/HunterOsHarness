from __future__ import annotations

import pytest

from hunter.agent.prompts import _source_audit_method, _surface_hint


def test_source_audit_method_has_four_steps():
    m = _source_audit_method()
    for marker in ("SOURCE AUDIT METHOD", "A. MAP", "B. RANK", "C. READ AND MATCH", "D. REPORT"):
        assert marker in m
    # The failure mode this exists to prevent must be named explicitly.
    assert "README" in m


def test_repo_hint_carries_the_method():
    h = _surface_hint("https://github.com/Shopify/money", None)
    assert "SOURCE AUDIT METHOD" in h
    assert "git clone" in h


def test_local_source_tree_gets_count_and_method(tmp_path):
    (tmp_path / "app.py").write_text("print(1)\n")
    (tmp_path / "lib.rb").write_text("puts 1\n")
    (tmp_path / "README.md").write_text("docs\n")
    h = _surface_hint("http://127.0.0.1:1/", str(tmp_path))
    assert "source-code repository" in h
    assert "2 source file(s)" in h
    assert "SOURCE AUDIT METHOD" in h


def test_empty_dir_gets_no_hint(tmp_path):
    (tmp_path / "README.md").write_text("only docs\n")
    assert _surface_hint("http://127.0.0.1:1/", str(tmp_path)) == ""


def test_platform_page_gets_no_method():
    h = _surface_hint("https://github.com/login", None)
    assert "platform page" in h
    assert "SOURCE AUDIT METHOD" not in h


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q", "-p", "no:warnings"]))