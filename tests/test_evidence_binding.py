"""R7/R8: evidence reuse and off-topic evidence must be refused.

Replays the exact fabrication shape from the Shopify run: one changelog grep
cited as proof, then the same id reused for a second, unrelated claim.
"""
from __future__ import annotations

import pytest

from hunter.agent.tools.registry import _create_finding_request as create_finding_request
from hunter.agent.tools_base import ToolContext
from hunter.kernel.ledger import Ledger
from hunter.tools.scope import ScopeSet


def _ctx(tmp_path):
    ledger = Ledger(tmp_path / "ledger.db")
    run_id = "R-test"
    ledger.create_run(run_id, "https://github.com/Shopify/money", "llm", "gh")
    ctx = ToolContext(
        run_id=run_id,
        ledger=ledger,
        http=None,
        scope=ScopeSet(allowed_hosts=frozenset({"github.com"}),
                       local_roots=(str(tmp_path / "clone"),)),
        target_url="/tmp/clone",
        emit=lambda *a, **k: None,
        config={"local_root": str(tmp_path / "clone")},
    )
    return ctx, ledger


def _add_evidence(ledger, run_id, hits):
    return ledger.add_evidence(run_id, "local_read", {"hits": hits, "query": "grep"})


def _claim(ctx, evidence_ids, title, endpoint="/tmp/clone/lib/money.rb"):
    return create_finding_request(
        {
            "title": title,
            "description": "A concrete issue found in the cloned source.",
            "impact": "Demonstrated by the cited read.",
            "severity_justification": "Reachable from request input.",
            "counterevidence": "Checked the surrounding call path; no guard present.",
            "severity": "medium",
            "confidence": "high",
            "cwe": "CWE-79",
            "endpoint": endpoint,
            "method": "GET",
            "evidence_ids": evidence_ids,
            "klass": "open-redirect",
            "check_id": "open-redirect",
            "cwe": "CWE-601",
        },
        ctx,
    )


def test_doc_only_evidence_is_refused(tmp_path):
    ctx, ledger = _ctx(tmp_path)
    ev = _add_evidence(ledger, "R-test", [
        {"path": ".changeset/pos-remove-action-api.md", "line": 6, "text": "remove API"},
    ])
    out = _claim(ctx, [ev], "Open Redirect in UI Extension")
    assert out.blocked is True, out
    assert out.code == "finding.r8_evidence_off_topic", out


def test_source_evidence_is_accepted(tmp_path):
    ctx, ledger = _ctx(tmp_path)
    ev = _add_evidence(ledger, "R-test", [
        {"path": "lib/money.rb", "line": 42, "text": "redirect_to params[:next]"},
    ])
    out = _claim(ctx, [ev], "Open redirect in money helper")
    assert out.blocked is False, out


def test_evidence_reuse_is_refused(tmp_path):
    ctx, ledger = _ctx(tmp_path)
    ev = _add_evidence(ledger, "R-test", [
        {"path": "lib/money.rb", "line": 42, "text": "redirect_to params[:next]"},
    ])
    first = _claim(ctx, [ev], "Open redirect in money helper")
    assert first.blocked is False, first

    # Same evidence id, different claim, different key -> must be refused.
    second = _claim(
        ctx, [ev], "Reflected XSS in money helper",
        endpoint="/tmp/clone/lib/other.rb",
    )
    assert second.blocked is True, second
    assert second.code == "finding.r7_evidence_reused", second

def test_mixed_doc_majority_is_refused(tmp_path):
    """18 docs hits + 2 incidental non-doc hits is still a docs search."""
    ctx, ledger = _ctx(tmp_path)
    hits = [{"path": ".docs/dependencies.md", "line": i, "text": "x"} for i in range(18)]
    hits += [{"path": ".github/workflows/bundle-size.yml", "line": 1, "text": "y"},
             {"path": ".github/pull_request_template.md", "line": 2, "text": "z"}]
    ev = _add_evidence(ledger, "R-test", hits)
    out = _claim(ctx, [ev], "package.json reveals dependency versions")
    assert out.blocked is True, out
    assert out.code == "finding.r8_evidence_off_topic", out


def test_pure_source_majority_is_accepted(tmp_path):
    ctx, ledger = _ctx(tmp_path)
    hits = [{"path": f"lib/mod{i}.rb", "line": i, "text": "redirect_to x"} for i in range(6)]
    hits.append({"path": "README.md", "line": 1, "text": "docs"})
    ev = _add_evidence(ledger, "R-test", hits)
    out = _claim(ctx, [ev], "Open redirect in money helper")
    assert out.blocked is False, out


def test_report_finding_tool_is_not_broken():
    """report_finding used to ImportError on a symbol that does not exist."""
    from hunter.agent.tools.registry import _report_finding  # noqa: F401
    import inspect
    src = inspect.getsource(_report_finding)
    assert "Confidence" not in src, "report_finding imports a symbol that no longer exists"


def test_ci_workflow_file_is_not_code_evidence(tmp_path):
    """.github/workflows/*.yml backed a 'package.json exposure' claim."""
    ctx, ledger = _ctx(tmp_path)
    ev = _add_evidence(ledger, "R-test", [
        {"path": ".github/workflows/freshness.yml", "line": 1, "text": "on: push"},
    ])
    out = _claim(ctx, [ev], "Package.json Information Exposure",
                 endpoint="/package.json")
    assert out.blocked is True, out
    assert out.code == "finding.r8_evidence_off_topic", out


def test_gitlab_ci_file_is_not_code_evidence(tmp_path):
    ctx, ledger = _ctx(tmp_path)
    ev = _add_evidence(ledger, "R-test", [
        {"path": ".gitlab/ci/build.yml", "line": 3, "text": "script: make"},
    ])
    out = _claim(ctx, [ev], "Package.json Information Exposure",
                 endpoint="/package.json")
    assert out.blocked is True, out


def test_empty_hits_local_read_is_refused(tmp_path):
    """A local_read with no hits (README dump) cannot back a code claim."""
    ctx, ledger = _ctx(tmp_path)
    ev = ledger.add_evidence("R-test", "local_read", {"hits": [], "text": "# Worldwide\n\nThe gem..."})
    out = _claim(ctx, [ev], "Evidence IDs present in audit directory")
    assert out.blocked is True, out
    assert out.code == "finding.r8_evidence_off_topic", out


@pytest.mark.parametrize("endpoint", [
    "https://github.com/login",
    "https://github.com/login/",
    "https://github.com/features/copilot",
    "https://github.com/marketplace",
])
def test_github_platform_endpoint_is_refused(tmp_path, endpoint):
    ctx, ledger = _ctx(tmp_path)
    ev = ledger.add_evidence("R-test", "http_exchange", {"method": "GET", "url": endpoint})
    out = _claim(ctx, [ev], "Missing security header on GitHub page", endpoint=endpoint)
    assert out.blocked is True, out
    assert out.code == "finding.r9_github_platform", out
