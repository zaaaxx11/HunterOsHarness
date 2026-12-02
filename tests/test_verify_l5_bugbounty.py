from __future__ import annotations

import pytest

from hunter.verify import triage_finding


# --- 1. Out-of-scope target => DO NOT SUBMIT -----------------------------
def test_out_of_scope_is_do_not_submit():
    f = {
        "target": "https://github.com/btcgpu/developer-portal",
        "title": "Reflected XSS",
        "poc": "GET https://github.com/x HTTP/1.1",
    }
    r = triage_finding(f, in_scope=["btcgpu.org", "btgofficial.org"])
    assert r.verdict == "DO NOT SUBMIT"
    assert any(c.category == "scope" for c in r.checks)


# --- 2. Excluded class (missing security headers) => DO NOT SUBMIT -------
def test_missing_headers_excluded():
    f = {
        "target": "https://btcgpu.org/",
        "title": "Missing Security Headers",
        "description": "The main page lacks X-Frame-Options and HSTS (missing security headers).",
        "poc": "GET https://btcgpu.org/ HTTP/1.1\nHTTP/1.1 200 OK",
    }
    r = triage_finding(f, in_scope=["btcgpu.org"])
    assert r.verdict == "DO NOT SUBMIT"


# --- 3. XSS with real PoC + proven impact => READY -----------------------
def test_xss_ready_when_poc_and_proof():
    f = {
        "target": "https://btcgpu.org/search",
        "title": "Reflected XSS in /search via q",
        "description": "The q parameter is echoed unescaped into the HTML body.",
        "poc": (
            "GET https://btcgpu.org/search?q=<svg/onload=alert(document.domain)> HTTP/1.1\n"
            "HTTP/1.1 200 OK\n"
            "<body><div><svg/onload=alert(document.domain)></svg></div></body>"
        ),
        "impact": "I executed alert(document.domain), confirming JS execution in the btcgpu.org origin.",
    }
    r = triage_finding(f, in_scope=["btcgpu.org"])
    assert r.verdict == "READY"


# --- 4. XSS claimed but impact theoretical => NEEDS FIXES ----------------
def test_xss_theoretical_impact_needs_fixes():
    f = {
        "target": "https://btcgpu.org/search",
        "title": "Reflected XSS in /search via q",
        "description": "The q parameter is reflected.",
        "poc": "GET https://btcgpu.org/search?q=<svg/onload=alert(1)> HTTP/1.1\nHTTP/1.1 200",
        "impact": "This could lead to account takeover and session hijacking.",
    }
    r = triage_finding(f, in_scope=["btcgpu.org"])
    assert r.verdict == "NEEDS FIXES"
    assert any(c.category == "impact" for c in r.checks)


# --- 5. No PoC at all => NEEDS FIXES (not READY) ------------------------
def test_no_poc_needs_fixes():
    f = {
        "target": "https://btcgpu.org/",
        "title": "Stored XSS",
        "description": "A stored XSS exists somewhere on the site.",
    }
    r = triage_finding(f, in_scope=["btcgpu.org"])
    assert r.verdict in ("NEEDS FIXES", "DO NOT SUBMIT")
    assert any(c.category == "poc" for c in r.checks)


# --- 6. Publishable key reported as secret => MAJOR gotcha --------------
def test_publishable_key_flagged():
    f = {
        "target": "https://btcgpu.org/",
        "title": "Leaked Google Maps API key",
        "description": "A Google Maps browser key is present in the JS bundle.",
        "poc": "GET https://btcgpu.org/static/app.js HTTP/1.1\nHTTP/1.1 200\nconst MAPS_KEY='AIza...'",
        "impact": "The key is exposed in client-side code.",
    }
    r = triage_finding(f, in_scope=["btcgpu.org"])
    assert any(c.category == "gotcha" and "publishable" in c.quote.lower() for c in r.checks)


# --- 7. SSRF claimed without inbound callback => MAJOR gotcha -----------
def test_ssrf_no_callback_major():
    f = {
        "target": "https://btcgpu.org/api/fetch",
        "title": "SSRF in /api/fetch",
        "description": "The url parameter fetches arbitrary URLs.",
        "poc": "POST https://btcgpu.org/api/fetch HTTP/1.1\nurl=https://example.com\nHTTP/1.1 200",
        "impact": "Internal services could be reached.",
    }
    r = triage_finding(f, in_scope=["btcgpu.org"])
    assert any(c.category == "gotcha" and "ssrf" in c.quote.lower() for c in r.checks)


# --- 8. AI-slop prose => flagged ----------------------------------------
def test_ai_slop_flagged():
    f = {
        "target": "https://btcgpu.org/",
        "title": "Reflected XSS",
        "description": "Cross-Site Scripting (XSS) is a type of injection attack where malicious scripts are injected. In conclusion, this vulnerability highlights the need to validate all user input and use parameterized queries.",
        "poc": "GET https://btcgpu.org/x?q=<script>alert(document.domain)</script> HTTP/1.1\nHTTP/1.1 200\n<script>alert(document.domain)</script>",
        "impact": "I demonstrated alert(document.domain) executing in the origin.",
    }
    r = triage_finding(f, in_scope=["btcgpu.org"])
    assert any(c.category == "ai-slop" for c in r.checks)


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q", "-p", "no:warnings"]))