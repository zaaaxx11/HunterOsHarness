"""Layer 5 — bug-bounty finding triage (adapted from yeswehack/claude-kit).

Applies the claude-kit discipline to a HunterOS finding *before* it is handed to a
bug-bounty program (e.g. BTCGPU responsible-disclosure). The layer neither invents
facts nor upgrades a finding to "ready" on model opinion alone — it returns a
triage verdict (READY / NEEDS FIXES / DO NOT SUBMIT) backed by concrete, cited
checks. Every rule below is derived from the claude-kit always-on rules,
triage skill, write skill, and per-class gotchas reference.

Contract (same spirit as L1-L4):
- A finding whose PoC cannot be replayed from the artifacts on disk degrades to
  NEEDS FIXES / DO NOT SUBMIT. It is never "ready" on the strength of a
  description without a captured request/response.
- Theoretical impact ("could", "may", "potentially") is stripped unless the PoC
  demonstrably shows it.
- Scope is checked against an explicit in-scope list; an out-of-scope asset is an
  immediate DO NOT SUBMIT.

This module is pure-Python (no network, no LLM required) so it can run inside the
verify pipeline deterministically. An optional `call_llm` may be supplied for the
AI-slop prose pass, but the verdict never depends on it.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Callable

# ---------------------------------------------------------------------------
# Verdict + reason model
# ---------------------------------------------------------------------------

VERDICTS = ("READY", "NEEDS FIXES", "DO NOT SUBMIT")


@dataclass
class Check:
    severity: str          # "critical" | "major" | "minor"
    category: str          # e.g. "scope", "poc", "impact", "ai-slop", "gotcha"
    quote: str             # what in the finding triggered it
    fix: str               # concrete instruction to the hunter

    def as_dict(self) -> dict[str, str]:
        return {
            "severity": self.severity,
            "category": self.category,
            "quote": self.quote,
            "fix": self.fix,
        }


@dataclass
class TriageResult:
    verdict: str
    checks: list[Check] = field(default_factory=list)
    good: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "verdict": self.verdict,
            "critical": [c.as_dict() for c in self.checks if c.severity == "critical"],
            "major": [c.as_dict() for c in self.checks if c.severity == "major"],
            "minor": [c.as_dict() for c in self.checks if c.severity == "minor"],
            "whats_good": self.good,
        }


# ---------------------------------------------------------------------------
# Scope discipline
# ---------------------------------------------------------------------------

# Vuln classes most programs exclude — a finding in these is DO NOT SUBMIT unless
# the program explicitly lists it. Mirrors claude-kit triage Section 1.
EXCLUDED_CLASSES = {
    "missing security headers": "missing-security-headers / header-only findings are excluded by most programs",
    "spf": "SPF/DKIM/DMARC misconfig excluded by BTCGPU policy (their RD states so explicitly)",
    "dkim": "SPF/DKIM/DMARC misconfig excluded by BTCGPU policy",
    "dmarc": "SPF/DKIM/DMARC misconfig excluded by BTCGPU policy",
    "self-xss": "self-XSS is excluded by every program",
    "clickjacking": "clickjacking on non-sensitive pages excluded by most programs",
    "rate limit": "rate-limit without meaningful impact excluded by most programs",
    "rate-limit": "rate-limit without meaningful impact excluded by most programs",
    "out of scope": "target is not in the in-scope list",
    "out-of-scope": "target is not in the in-scope list",
}


def _scope_check(finding: dict[str, Any], in_scope: list[str]) -> list[Check]:
    """Critical: asset must be in the explicit in-scope list / wildcard."""
    checks: list[Check] = []
    target = str(finding.get("target") or finding.get("endpoint") or finding.get("url") or "")
    host = re.sub(r"^https?://", "", target).split("/")[0].lower()

    if not in_scope:
        checks.append(Check(
            "critical", "scope",
            quote="no in-scope list supplied",
            fix="provide the program's in-scope domains before triage; scope cannot be inferred from the domain name alone",
        ))
        return checks

    matched = any(
        host == s.lower() or host.endswith("." + s.lower()) or ("*" in s and re.match(s.replace("*", ".*"), host))
        for s in in_scope
    )
    if not matched:
        checks.append(Check(
            "critical", "scope",
            quote=f"target host {host!r} not in in-scope list {in_scope!r}",
            fix="confirm the asset is named in the program scope or obtain pre-approval; do not submit out-of-scope",
        ))
        return checks

    # Excluded vuln classes
    desc = " ".join(str(finding.get(k) or "") for k in ("title", "description", "impact", "cwe")).lower()
    for needle, why in EXCLUDED_CLASSES.items():
        if needle in desc:
            checks.append(Check(
                "critical", "scope",
                quote=f"class '{needle}' present; {why}",
                fix="this class is excluded — do not submit, or confirm the program explicitly includes it",
            ))
    return checks


# ---------------------------------------------------------------------------
# PoC quality — replayability bar (claude-kit: a triager with zero context
# must be able to replay it from scratch)
# ---------------------------------------------------------------------------

def _poc_check(finding: dict[str, Any]) -> list[Check]:
    checks: list[Check] = []
    title = str(finding.get("title") or "")
    desc = str(finding.get("description") or "")
    impact = str(finding.get("impact") or "")
    payload = str(finding.get("payload_used") or finding.get("payload") or "")
    poc = str(finding.get("poc") or finding.get("proof_of_concept") or finding.get("evidence") or "")

    # 1. No concrete PoC at all
    has_request = bool(re.search(r"(GET|POST|PUT|DELETE|PATCH)\s+https?://", poc, re.I) or "curl" in poc.lower())
    has_response = ("HTTP/" in poc) or ("status" in poc.lower()) or ("response" in poc.lower())
    if not has_request and not payload:
        checks.append(Check(
            "critical", "poc",
            quote="no raw request or payload in the finding",
            fix="include the exact request (method, URL, headers, body) a triager can paste into Repeater",
        ))
    elif has_request and not has_response:
        checks.append(Check(
            "major", "poc",
            quote="request present but no response/observed result shown",
            fix="show the actual response (status + relevant body) the PoC produced",
        ))

    # 2. Steps skip the interesting part (but tolerate '...' inside HTML body)
    poc_low = poc
    # strip html-ish fragments so '<body>...</body>' doesn't trip the elision check
    stripped = re.sub(r"<[^>]+>", "", poc_low)
    if "etc." in stripped.lower() or re.search(r"\.\.\.(?!\s*</)", poc_low):
        checks.append(Check(
            "critical", "poc",
            quote="PoC uses '...' or 'etc.' where the exploit happens",
            fix="write every step verbatim; do not elide the interesting part",
        ))

    # 3. Claimed impact not demonstrated
    impact_claims = re.findall(r"\b(could|may|might|potentially|with the right conditions|an attacker can)\b", impact, re.I)
    if impact_claims and not re.search(r"(I demonstrated|I executed|observed|PoC step \d+ shows)", impact, re.I):
        checks.append(Check(
            "major", "impact",
            quote=f"theoretical language in impact: {impact_claims[0]!r}",
            fix="write only what the PoC demonstrates; drop 'could/may/potentially' unless proven",
        ))

    # 4. Unicode / smart quotes in payloads break replay
    if re.search(r"[\u2018\u2019\u201c\u201d\u2013\u2192]", payload + poc):
        checks.append(Check(
            "minor", "poc",
            quote="smart quotes / unicode arrows in payload or PoC",
            fix="replace with ASCII so the payload copy-pastes and replays cleanly",
        ))
    return checks


# ---------------------------------------------------------------------------
# AI-slop prose patterns (claude-kit references/ai-slop.md, condensed)
# ---------------------------------------------------------------------------

AI_SLOP_PATTERNS = [
    (r"in conclusion", "conclusion paragraph on a simple bug"),
    (r"it is important to note", "filler emphasis phrase"),
    (r"this vulnerability highlights", "generic emphasis phrase"),
    (r"this report has demonstrated", "self-summarizing closing"),
    (r"cross-site scripting \(xss\) is (a type|an injection)", "OWASP boilerplate definition inline"),
    (r"validate all user input", "generic mitigation without code-path context"),
    (r"use parameterized queries", "generic mitigation without code-path context"),
    (r"follow (the )?owasp", "generic OWASP pointer"),
    (r"as an ai language model|the ai assistant", "model self-reference — strip it"),
    (r"easily exploitable|trivially exploitable", "confidence without a working one-step PoC"),
]


def _ai_slop_check(finding: dict[str, Any]) -> list[Check]:
    checks: list[Check] = []
    text = " ".join(str(finding.get(k) or "") for k in ("title", "description", "impact", "remediation", "exploitation"))
    low = text.lower()
    for pat, why in AI_SLOP_PATTERNS:
        if re.search(pat, low, re.I):
            checks.append(Check(
                "strong" if pat.startswith(("in conclusion", "as an ai", "easily", "trivially")) else "minor",
                "ai-slop",
                quote=f"matched /{pat}/ — {why}",
                fix=f"remove the {why}; keep the report as lab notes, not a textbook",
            ))
    # Structural: too many H2/H3 for a one-step bug
    if text.count("\n#") + text.count("\n*") > 8 and len(text) < 1500:
        checks.append(Check(
            "minor", "ai-slop",
            quote="excessive sectioning for a short report",
            fix="collapse Introduction/Background/Conclusion into Description",
        ))
    return checks


# ---------------------------------------------------------------------------
# Per-class minimum-proof gotchas (claude-kit skills/gotchas, condensed)
# ---------------------------------------------------------------------------

CLASS_PROOFS = {
    "xss": "JS execution on target origin (alert(document.domain)); injection context stated; reflected/stored/DOM type stated",
    "sqli": "sentinel value / table name / DB version returned, OR controlled SLEEP(n), OR boolean oracle with differential",
    "ssrf": "inbound request observed on hunter-controlled endpoint; reach shown (internal host / 169.254.169.254 / localhost)",
    "idor": "two accounts A and B; A reads/modifies B's resource; B's data + id shown",
    "csrf": "working PoC HTML that performs a sensitive action when visited by an authenticated victim",
    "rce": "in-band command output (id/whoami) OR OOB callback with payload marker; injection point literal",
    "ssti": "{{7*7}} -> 49 with engine identified; RCE needs RCE-class proof",
    "xxe": "external entity resolved; file content returned or OOB callback with content",
    "open redirect": "single URL redirecting to hunter-controlled domain on a security-relevant path",
    "auth bypass": "sensitive endpoint/action reached without required auth state; real data returned",
    "information disclosure": "exact location of the secret; secret still valid (one 200 call); concrete access it grants",
    "cors misconfig": "ACAO reflects attacker Origin AND ACAC: true AND returns session-authed sensitive data; working fetch PoC",
    "path traversal": "file outside intended dir retrieved, content shown; exact param + payload literal",
    "race condition": "broken invariant under concurrency; before/after persisted state shown; concurrency method stated",
}


def _class_check(finding: dict[str, Any]) -> list[Check]:
    checks: list[Check] = []
    title = str(finding.get("title") or "").lower()
    desc = str(finding.get("description") or "").lower()
    # detect claimed class
    claimed = None
    for cls in CLASS_PROOFS:
        if cls in title or cls in desc or cls.replace(" ", "") in title.replace(" ", ""):
            claimed = cls
            break
    if not claimed:
        return checks  # general rigor already covered by poc/impact
    poc = str(finding.get("poc") or finding.get("evidence") or "")
    proof_req = CLASS_PROOFS[claimed]
    # crude presence heuristics per class
    missing = []
    if claimed == "xss" and "document.domain" not in poc and "alert(" not in poc:
        missing.append("no alert(document.domain) / JS execution proof")
    if claimed == "ssrf" and "collaborator" not in poc.lower() and "webhook" not in poc.lower() and "169.254.169.254" not in poc:
        missing.append("no inbound callback / metadata reach shown")
    if claimed == "idor" and ("account a" not in poc.lower() and "account b" not in poc.lower() and "victim" not in poc.lower()):
        missing.append("no cross-account (A reads B) proof")
    if claimed == "rce" and "id" not in poc and "whoami" not in poc and "callback" not in poc.lower():
        missing.append("no command output / OOB callback shown")
    if claimed == "cors misconfig" and ("access-control-allow-credentials" not in poc.lower() and "acac" not in poc.lower()):
        missing.append("no ACAC:true + credentialed sensitive-data read shown")
    if missing:
        checks.append(Check(
            "major", "gotcha",
            quote=f"class '{claimed}' claimed but: {'; '.join(missing)}",
            fix=f"minimum proof for {claimed}: {proof_req}",
        ))
    return checks


# ---------------------------------------------------------------------------
# Public / publishable key guard (claude-kit gotchas: information disclosure)
# ---------------------------------------------------------------------------

PUBLISHABLE_KEY_HINTS = (
    "google maps", "maps.googleapis", "firebase", "pk_", "pk_live", "pk_test",
    "sentry dsn", "sentry.io", "recaptcha", "mixpanel", "analytics", "gtag",
    "google tag manager", "gtm-", "stripe publishable",
)


def _secret_check(finding: dict[str, Any]) -> list[Check]:
    checks: list[Check] = []
    title = str(finding.get("title") or "").lower()
    desc = str(finding.get("description") or "").lower()
    if "secret" in title or "leak" in title or "api key" in title or "credential" in title:
        low = (title + " " + desc)
        for hint in PUBLISHABLE_KEY_HINTS:
            if hint in low:
                checks.append(Check(
                    "major", "gotcha",
                    quote=f"possible publishable key ({hint}) reported as a secret leak",
                    fix="publishable browser keys are by design; prove a real non-intended capability (e.g. unrestricted billing) or it is N/A",
                ))
                break
        # require 'still valid' proof
        if "200" not in desc and "authenticated call" not in desc and "succeeds" not in desc:
            checks.append(Check(
                "major", "gotcha",
                quote="secret reported without proof it is still valid",
                fix="show one authenticated 200 with the secret (redacted) proving it is live and privileged",
            ))
    return checks


# ---------------------------------------------------------------------------
# Orchestrator
# ---------------------------------------------------------------------------

def triage_finding(
    finding: dict[str, Any],
    in_scope: list[str] | None = None,
    call_llm: Callable[[str], str] | None = None,
) -> TriageResult:
    """Run the claude-kit triage ladder on one finding and return a verdict.

    Verdict precedence (worst-first):
      DO NOT SUBMIT  <- any critical check
      NEEDS FIXES    <- any major check, or any 'strong' ai-slop
      READY          <- only when no critical/major and at least a PoC exists

    A finding is NEVER marked READY solely because a model said so.
    """
    in_scope = in_scope or []
    checks: list[Check] = []
    good: list[str] = []

    checks += _scope_check(finding, in_scope)
    # If scope already failed critically, stop the rest (claude-kit: early exit)
    if any(c.severity == "critical" for c in checks):
        return TriageResult(verdict="DO NOT SUBMIT", checks=checks, good=good)

    checks += _poc_check(finding)
    checks += _ai_slop_check(finding)
    checks += _class_check(finding)
    checks += _secret_check(finding)

    # optional LLM prose pass (does not change verdict, only appends notes)
    if call_llm is not None:
        try:
            note = call_llm(_triage_prompt(finding, checks))
            if note:
                good.append("llm_review: " + note[:200])
        except Exception:  # noqa: BLE001 — review is best-effort
            pass

    has_poc = bool(re.search(r"(GET|POST)\s+https?://", str(finding.get("poc") or finding.get("evidence") or ""), re.I))
    if has_poc:
        good.append("PoC present as replayable request")

    critical = [c for c in checks if c.severity == "critical"]
    major = [c for c in checks if c.severity in ("major", "strong")]

    if critical:
        verdict = "DO NOT SUBMIT"
    elif major:
        verdict = "NEEDS FIXES"
    elif has_poc:
        verdict = "READY"
    else:
        verdict = "NEEDS FIXES"

    return TriageResult(verdict=verdict, checks=checks, good=good)


def _triage_prompt(finding: dict[str, Any], checks: list[Check]) -> str:
    f = {k: str(v)[:400] for k, v in finding.items() if isinstance(v, (str, int, float))}
    return (
        "Review this bug-bounty finding for AI-slop only (do not change the verdict). "
        f"Finding: {json_dumps(f)}\nExisting checks: {[c.as_dict() for c in checks]}\n"
        "Reply with one line: any remaining slop, or 'clean'."
    )


def json_dumps(obj: Any) -> str:
    import json
    return json.dumps(obj, default=str)


__all__ = [
    "triage_finding",
    "TriageResult",
    "Check",
    "VERDICTS",
    "EXCLUDED_CLASSES",
    "CLASS_PROOFS",
]
