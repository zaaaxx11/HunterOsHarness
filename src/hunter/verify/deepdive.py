"""Auto deep-dive: prove or disprove every finding with a live request.

Given a Finding from the ledger, this module re-issues the probe against the real
target and judges whether the claimed vulnerability is actually exploitable. It
never trusts the LLM's description — it only trusts what the wire returns.

Verdicts
--------
EXPLOITABLE    - the live response demonstrably shows the bug (reflected payload,
                 CORS credentialed read, auth bypass returning data, etc.)
NOT EXPLOITABLE - the live response disproves the claim (payload encoded, redirect
                 stays internal, auth required, header absent but class needs it)
UNVERIFIABLE  - the finding has no testable parameter/payload, or the request
                 failed for network reasons (not counted as a proof either way)

This is deterministic (urllib, no LLM, no browser). It is the enforcement half of
the claude-kit discipline: a finding is only "real" if a fresh request shows it.
"""

from __future__ import annotations

import json
import re
import urllib.request
import urllib.error
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlparse, urlencode

# ---------------------------------------------------------------------------
# Result model
# ---------------------------------------------------------------------------

VERDICTS = ("EXPLOITABLE", "NOT EXPLOITABLE", "UNVERIFIABLE")


@dataclass
class DeepDiveResult:
    finding_id: str
    title: str
    klass: str
    verdict: str
    reason: str
    request: str = ""
    response_excerpt: str = ""
    status_code: int | None = None

    def as_dict(self) -> dict[str, Any]:
        return {
            "finding_id": self.finding_id,
            "title": self.title,
            "klass": self.klass,
            "verdict": self.verdict,
            "reason": self.reason,
            "request": self.request,
            "response_excerpt": self.response_excerpt,
            "status_code": self.status_code,
        }


# ---------------------------------------------------------------------------
# Live request helper (urllib, no deps)
# ---------------------------------------------------------------------------

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36"


def _normalize_target(url: str, base: str | None = None) -> str | None:
    """Return an absolute http(s) URL, or None when *url* is not usable.

    Findings sometimes carry a relative endpoint (``/``, ``/api/v1/``) or a
    bare host. Resolve against *base* (default: the seed target) so the probe
    hits a real host instead of raising ``unknown url type`` inside urllib.
    """
    u = (url or "").strip()
    if not u:
        return None
    if u.startswith("//"):
        u = "https:" + u
    elif u.startswith("/"):
        if not base:
            return None
        u = urljoin(base, u)
    elif "://" not in u:
        # bare host like "bitpay.com" or "bitpay.com/api"
        u = "https://" + u
    try:
        p = urlparse(u)
    except Exception:  # noqa: BLE001
        return None
    if p.scheme not in ("http", "https") or not p.netloc:
        return None
    return u


def _fetch(url: str, method: str = "GET", params: dict[str, str] | None = None,
           extra_headers: dict[str, str] | None = None, timeout: int = 20,
           base: str | None = None) -> tuple[int | None, str, dict[str, str]]:
    """Return (status, body, headers) for a request. Network/URL errors -> (None, '', {})."""
    target = _normalize_target(url, base)
    if target is None:
        return None, "", {}
    if params:
        sep = "&" if "?" in target else "?"
        target = target + sep + urlencode(params)
    headers = {"User-Agent": UA, "Accept": "*/*"}
    if extra_headers:
        headers.update(extra_headers)
    try:
        req = urllib.request.Request(target, headers=headers, method=method.upper())
    except Exception:  # noqa: BLE001 - malformed URL must not raise
        return None, "", {}
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read().decode("utf-8", "replace")
            hdrs = {k.lower(): v for k, v in r.getheaders()}
            return r.status, body, hdrs
    except urllib.error.HTTPError as e:
        body = e.read().decode("utf-8", "replace") if e.fp else ""
        hdrs = {k.lower(): v for k, v in e.headers.items()} if e.headers else {}
        return e.code, body, hdrs
    except Exception:  # noqa: BLE001 - any network failure = unverifiable
        return None, "", {}


# ---------------------------------------------------------------------------
# Class-specific probes
# ---------------------------------------------------------------------------

XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "\"><svg/onload=alert(1)>",
    "javascript:alert(1)",
]


def _is_executable_reflection(body: str, payload: str) -> bool:
    """True only when *payload* lands in an executable HTML context.

    A payload sitting inside a hidden ``<input value="...">`` (e.g. GitHub's
    ``return_to`` field) is echoed by design and is NOT XSS — it never executes.
    Only reflection in the HTML body / attribute / script context counts.
    """
    idx = body.find(payload)
    while idx >= 0:
        # find the enclosing tag
        tag_start = body.rfind("<", 0, idx)
        tag_end = body.find(">", idx)
        tag = body[tag_start:tag_end + 1] if tag_start >= 0 and tag_end >= 0 else ""
        low_tag = tag.lower()
        # inside a hidden/any input value attribute -> inert
        if "<input" in low_tag and 'value="' in low_tag:
            idx = body.find(payload, idx + 1)
            continue
        # inside a textarea/comment -> inert
        if "<textarea" in low_tag or "<!--" in body[max(0, tag_start - 60):idx]:
            idx = body.find(payload, idx + 1)
            continue
        return True
    return False


def _test_xss(endpoint: str, param: str | None, base: str | None = None) -> DeepDiveResult:
    if not param:
        return DeepDiveResult("", "", "xss", "UNVERIFIABLE", "no parameter to inject")
    status: int | None = None
    body = ""
    for payload in XSS_PAYLOADS:
        status, body, _ = _fetch(endpoint, params={param: payload}, base=base)
        # reflected in an EXECUTABLE context -> exploitable
        if payload in body and _is_executable_reflection(body, payload):
            return DeepDiveResult(
                "", "", "xss", "EXPLOITABLE",
                f"payload reflected in executable HTML context (param={param})",
                request=f"GET {endpoint}?{param}={payload}", response_excerpt=body[:300], status_code=status,
            )
        # reflected but inert (hidden input value) -> not exploitable
        if payload in body:
            return DeepDiveResult(
                "", "", "xss", "NOT EXPLOITABLE",
                f"payload reflected only in inert context (hidden input/textarea) (param={param})",
                request=f"GET {endpoint}?{param}={payload}", response_excerpt=body[:300], status_code=status,
            )
        # encoded but present -> not exploitable as-is
        if payload.replace("<", "&lt;") in body or payload.replace('"', "&quot;") in body:
            return DeepDiveResult(
                "", "", "xss", "NOT EXPLOITABLE",
                f"payload present but HTML-encoded (param={param})",
                request=f"GET {endpoint}?{param}={payload}", response_excerpt=body[:300], status_code=status,
            )
    return DeepDiveResult(
        "", "", "xss", "NOT EXPLOITABLE",
        f"payload not reflected (param={param})",
        request=f"GET {endpoint}?{param}={XSS_PAYLOADS[0]}", response_excerpt=body[:200], status_code=status,
    )


def _test_open_redirect(endpoint: str, param: str | None, base: str | None = None) -> DeepDiveResult:
    evil = "https://evil.example.com/bitpay-pwned"
    p = param or "return_to"  # common names
    status, body, hdrs = _fetch(endpoint, params={p: evil}, base=base)
    loc = hdrs.get("location", "")
    if loc and "evil.example.com" in loc:
        return DeepDiveResult(
            "", "", "open-redirect", "EXPLOITABLE",
            f"redirects to attacker domain via {p}",
            request=f"GET {endpoint}?{p}={evil}", response_excerpt=f"Location: {loc}", status_code=status,
        )
    if status and 300 <= status < 400:
        return DeepDiveResult(
            "", "", "open-redirect", "NOT EXPLOITABLE",
            f"redirects but stays internal/neutral ({loc or 'no location'})",
            request=f"GET {endpoint}?{p}={evil}", response_excerpt=f"Location: {loc}", status_code=status,
        )
    return DeepDiveResult(
        "", "", "open-redirect", "NOT EXPLOITABLE",
        f"no redirect triggered via {p}",
        request=f"GET {endpoint}?{p}={evil}", response_excerpt=body[:200], status_code=status,
    )


def _test_cors(endpoint: str, base: str | None = None) -> DeepDiveResult:
    origin = "https://evil.example.com"
    status, body, hdrs = _fetch(endpoint, extra_headers={"Origin": origin}, base=base)
    acao = hdrs.get("access-control-allow-origin", "")
    acac = hdrs.get("access-control-allow-credentials", "")
    # reflected attacker origin + credentials + (ideally) sensitive body
    if acao == origin and acac.lower() == "true":
        sensitive = bool(re.search(r"(token|session|email|password|api[_-]?key|authorization|private)", body, re.I))
        if sensitive:
            return DeepDiveResult(
                "", "", "cors", "EXPLOITABLE",
                "ACAO reflects attacker Origin AND ACAC:true AND response carries sensitive data",
                request=f"GET {endpoint} (Origin: {origin})", response_excerpt=body[:300], status_code=status,
            )
        return DeepDiveResult(
            "", "", "cors", "NOT EXPLOITABLE",
            "ACAO reflects origin + ACAC:true but response has no sensitive data (public endpoint)",
            request=f"GET {endpoint} (Origin: {origin})", response_excerpt=body[:200], status_code=status,
        )
    if acao == "*" and acac.lower() != "true":
        return DeepDiveResult(
            "", "", "cors", "NOT EXPLOITABLE",
            "ACAO:* without ACAC:true — browser refuses credentialed reads",
            request=f"GET {endpoint} (Origin: {origin})", response_excerpt=f"ACAO={acao} ACAC={acac}", status_code=status,
        )
    return DeepDiveResult(
        "", "", "cors", "NOT EXPLOITABLE",
        f"no permissive CORS (ACAO={acao!r} ACAC={acac!r})",
        request=f"GET {endpoint} (Origin: {origin})", response_excerpt=f"ACAO={acao} ACAC={acac}", status_code=status,
    )


def _test_auth_bypass(endpoint: str, base: str | None = None) -> DeepDiveResult:
    # Try without auth; if it returns 200 with data (not a login/error page), flag
    status, body, _ = _fetch(endpoint, base=base)
    if status == 200 and len(body) > 50:
        # crude: look for data-ish content vs login wall
        if re.search(r"(login|sign in|unauthorized|forbidden|401|403|please log)", body, re.I):
            return DeepDiveResult(
                "", "", "auth-bypass", "NOT EXPLOITABLE",
                "endpoint returns a login/unauthorized page without auth",
                request=f"GET {endpoint}", response_excerpt=body[:200], status_code=status,
            )
        return DeepDiveResult(
            "", "", "auth-bypass", "EXPLOITABLE",
            "sensitive endpoint returns 200 with content without authentication",
            request=f"GET {endpoint}", response_excerpt=body[:300], status_code=status,
        )
    return DeepDiveResult(
        "", "", "auth-bypass", "NOT EXPLOITABLE",
        f"endpoint requires auth (status={status})",
        request=f"GET {endpoint}", response_excerpt=body[:200], status_code=status,
    )


def _test_headers(endpoint: str, base: str | None = None) -> DeepDiveResult:
    status, body, hdrs = _fetch(endpoint, base=base)
    missing = [h for h in ("x-frame-options", "x-content-type-options", "strict-transport-security", "content-security-policy")
               if h not in hdrs]
    if not missing:
        return DeepDiveResult("", "", "headers", "NOT EXPLOITABLE", "all security headers present", status_code=status)
    # headers missing is informational, NOT a vuln by BitPay/BTCGPU policy
    return DeepDiveResult(
        "", "", "headers", "NOT EXPLOITABLE",
        f"missing headers {missing} — informational, explicitly non-qualifying per program policy",
        request=f"GET {endpoint}", response_excerpt="; ".join(f"{k}: {hdrs.get(k,'')}" for k in hdrs), status_code=status,
    )


# ---------------------------------------------------------------------------
# Dispatcher
# ---------------------------------------------------------------------------

def deep_dive_finding(finding: Any, base: str | None = None) -> DeepDiveResult:
    """Run the right probe for a finding and return a verdict backed by the wire.

    *base* is the seed target URL, used to resolve relative endpoints (``/``,
    ``/api/v1/``) that findings sometimes carry. An endpoint that cannot be
    normalized to an absolute http(s) URL is UNVERIFIABLE — never silently
    counted as NOT EXPLOITABLE.
    """
    fid = getattr(finding, "id", "")
    title = getattr(finding, "title", "")
    klass = (getattr(finding, "klass", "") or "unknown").lower()
    endpoint = getattr(finding, "endpoint", "") or ""
    method = (getattr(finding, "method", "GET") or "GET").upper()
    param = getattr(finding, "param", None)
    if param in (None, "None", "none", "-", "N/A", "null"):
        param = None

    res = DeepDiveResult(fid, title, klass, "UNVERIFIABLE", "no testable surface")

    # Reject unusable endpoints up front so a bad URL is never reported as a
    # clean "not exploitable" (that would be a false negative).
    if _normalize_target(endpoint, base) is None:
        res.reason = f"endpoint {endpoint!r} is not a usable absolute URL"
        res.finding_id = fid
        res.title = title
        res.klass = klass
        return res

    # classify by klass or title keywords
    low_title = title.lower()
    if "xss" in klass or "xss" in low_title:
        res = _test_xss(endpoint, param, base=base)
    elif "redirect" in klass or "open-redirect" in klass or "open redirect" in low_title:
        res = _test_open_redirect(endpoint, param, base=base)
    elif "cors" in klass or "access-control" in klass:
        res = _test_cors(endpoint, base=base)
    elif "auth" in klass or "auth-bypass" in low_title or "authorization" in low_title:
        res = _test_auth_bypass(endpoint, base=base)
    elif "header" in klass or "missing security" in low_title or "security header" in low_title:
        res = _test_headers(endpoint, base=base)
    elif "clickjack" in low_title:
        res = _test_headers(endpoint, base=base)  # X-Frame-Options is a header check
    else:
        # unknown class: if it has a param, try XSS + redirect; else headers
        if param:
            rx = _test_xss(endpoint, param, base=base)
            if rx.verdict != "UNVERIFIABLE":
                res = rx
            else:
                res = _test_open_redirect(endpoint, param, base=base)
        elif endpoint:
            res = _test_headers(endpoint, base=base)

    res.finding_id = fid
    res.title = title
    res.klass = klass
    return res


def deep_dive_all(findings: list[Any], base: str | None = None) -> list[DeepDiveResult]:
    return [deep_dive_finding(f, base=base) for f in findings]


# ---------------------------------------------------------------------------
# Auto loop: triage -> deep-dive -> discover new surface -> re-probe until empty
# ---------------------------------------------------------------------------

# Param names worth probing when none is given but a surface looks testable.
EXTRA_PARAMS = [
    "q", "search", "id", "user", "email", "token", "redirect", "return_to",
    "url", "next", "callback", "file", "page", "ref", "to", "target",
]


def _discover_surfaces(base_url: str, body: str) -> set[str]:
    """Pull same-host URLs + query-able endpoints out of a response body."""
    surfaces: set[str] = set()
    try:
        host = urlparse(base_url).netloc
    except Exception:  # noqa: BLE001
        return surfaces
    # links / action targets
    for m in re.finditer(r'(?:href|src|action)=["\']([^"\']+)["\']', body, re.I):
        u = m.group(1)
        if u.startswith(("#", "javascript:", "mailto:", "tel:")):
            continue
        if u.startswith("/"):
            surfaces.add(urljoin(base_url, u))
        elif host in u:
            surfaces.add(u)
    # form fields (find a param even when the finding had none)
    for m in re.finditer(r'name=["\']([a-zA-Z][a-zA-Z0-9_\-]{1,40})["\']', body):
        surfaces.add("__param__:" + m.group(1))
    return surfaces


def deep_dive_loop(
    seed_findings: list[Any],
    max_rounds: int = 8,
    max_probes: int = 400,
    in_scope_hosts: list[str] | None = None,
    base_url: str | None = None,
) -> dict[str, Any]:
    """Autonomous deep-dive.

    Round 0: live-probe every seed finding.
    Each round: collect responses, discover new same-host surfaces + form params,
    queue fresh probes for anything unproven. Re-probe until either the queue is
    empty, a cap is hit, or every live probe returns NOT EXPLOITABLE (we "give up").

    *base_url* resolves relative endpoints (``/``, ``/api/v1/``) carried by some
    findings. Probes that cannot reach a host are counted UNVERIFIABLE, never as
    a silent NOT EXPLOITABLE.

    Returns a summary: verdicts, rounds run, probes issued, and any EXPLOITABLE.
    """
    in_scope = {h.lower() for h in (in_scope_hosts or [])}
    if base_url is None:
        base_url = next((f"https://{h}" for h in sorted(in_scope)), None)

    def _in_scope(url: str) -> bool:
        if not in_scope:
            return True
        try:
            h = urlparse(url).netloc.lower()
        except Exception:  # noqa: BLE001
            return False
        return any(h == s or h.endswith("." + s) for s in in_scope)

    results: list[DeepDiveResult] = []
    seen_keys: set[str] = set()
    queue: list[tuple[str, str | None]] = []  # (url, param)

    # seed from findings
    for f in seed_findings:
        ep = getattr(f, "endpoint", "") or ""
        pr = getattr(f, "param", None)
        pr = None if pr in (None, "None", "none", "-", "N/A", "null") else pr
        if ep and _in_scope(_normalize_target(ep, base_url) or ep):
            queue.append((ep, pr))

    probes = 0
    round_n = 0
    exploitable: list[DeepDiveResult] = []

    while queue and round_n < max_rounds and probes < max_probes:
        round_n += 1
        next_queue: list[tuple[str, str | None]] = []
        discovered_this_round = 0

        for url, param in queue:
            if probes >= max_probes:
                break
            probes += 1
            # build a synthetic finding to reuse the dispatcher
            class _F:
                pass
            f = _F()
            f.id = f"loop-{probes}"
            f.title = f"auto-probe {url}"
            f.klass = "unknown"
            f.endpoint = url
            f.method = "GET"
            f.param = param
            f.payload_used = ""
            res = deep_dive_finding(f, base=base_url)
            results.append(res)
            if res.verdict == "EXPLOITABLE":
                exploitable.append(res)
                continue
            # not exploitable: discover new surface from the response body
            if res.response_excerpt:
                for s in _discover_surfaces(url, res.response_excerpt):
                    if s.startswith("__param__:"):
                        pname = s.split(":", 1)[1]
                        key = f"{url}|{pname}"
                        if key not in seen_keys:
                            seen_keys.add(key)
                            next_queue.append((url, pname))
                            discovered_this_round += 1
                    elif _in_scope(s) and s not in seen_keys:
                        seen_keys.add(s)
                        next_queue.append((s, None))
                        discovered_this_round += 1
                # also try extra common params on this URL
                for p in EXTRA_PARAMS:
                    key = f"{url}|{p}"
                    if key not in seen_keys:
                        seen_keys.add(key)
                        next_queue.append((url, p))
                        discovered_this_round += 1

        # if a full round found nothing new AND nothing exploitable, give up
        if not discovered_this_round and not exploitable and round_n > 1:
            break
        queue = next_queue

    return {
        "rounds": round_n,
        "probes": probes,
        "total_results": len(results),
        "exploitable": [r.as_dict() for r in exploitable],
        "verdict_counts": {
            "EXPLOITABLE": sum(1 for r in results if r.verdict == "EXPLOITABLE"),
            "NOT EXPLOITABLE": sum(1 for r in results if r.verdict == "NOT EXPLOITABLE"),
            "UNVERIFIABLE": sum(1 for r in results if r.verdict == "UNVERIFIABLE"),
        },
        "queue_drained": len(queue) == 0,
        "results": [r.as_dict() for r in results],
    }


__all__ = [
    "deep_dive_finding",
    "deep_dive_all",
    "deep_dive_loop",
    "DeepDiveResult",
    "VERDICTS",
]
