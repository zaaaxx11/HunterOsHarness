"""GitHub URL classification — one source of truth for every caller.

The prompt builder (``_surface_hint``) and the RAG clone step must agree on what
a github.com URL means. When they drift, the model is told "this is an org, audit
its repos" while the clone step happily tries to clone ``github.com/login`` — and
the run burns its budget on GitHub's own pages.

Kind is by URL shape, never by a hardcoded deny-list of paths:
  ROOT      github.com/                       (no segment)
  PLATFORM  github.com/<github-own-route>     (login, features, events, ...)
  ORG       github.com/<org>                  (one segment)
  REPO      github.com/<org>/<repo>[/...]     (two or more segments)

PLATFORM is a LABEL, not a block: a caller may still probe it, but it is GitHub's
own site and never the org/repo audit surface.
"""

from __future__ import annotations

from urllib.parse import urlparse

__all__ = ["kind_of", "platform", "GITHUB_HOSTS", "GITHUB_PLATFORM_ROUTES"]

GITHUB_HOSTS = frozenset({"github.com", "www.github.com"})

#: First path segments that are GitHub's own routes, not organizations.
GITHUB_PLATFORM_ROUTES = frozenset({
    "login", "logout", "signup", "join", "session", "password_reset",
    "features", "events", "settings", "notifications", "marketplace",
    "pricing", "about", "enterprise", "security", "topics", "collections",
    "sponsors", "orgs", "users", "search", "new", "explore", "trending",
    "apps", "site", "contact", "readme", "customer-stories", "solutions",
    "team", "premium-support", "github-copilot", "copilot", "dashboard",
    "account", "codespaces", "issues", "pulls", "sponsorships",
})

ROOT = "ROOT"
PLATFORM = "PLATFORM"
ORG = "ORG"
REPO = "REPO"
NONE = "NONE"


def _parts(url: str) -> list[str] | None:
    """Path segments when *url* is a GitHub URL, else None."""
    try:
        parsed = urlparse(url or "")
    except Exception:  # noqa: BLE001
        return None
    if parsed.scheme not in ("http", "https"):
        return None
    if parsed.netloc.lower() not in GITHUB_HOSTS:
        return None
    return [s for s in parsed.path.split("/") if s]


def kind_of(url: str) -> str:
    """Classify a GitHub URL as ROOT / PLATFORM / ORG / REPO, or NONE."""
    parts = _parts(url)
    if parts is None:
        return NONE
    if not parts:
        return ROOT
    if parts[0].lower() in GITHUB_PLATFORM_ROUTES:
        return PLATFORM
    if len(parts) >= 2:
        return REPO
    return ORG


def platform(url: str) -> str | None:
    """``"org/repo"`` for a REPO url, ``"org"`` for an ORG url, else None."""
    parts = _parts(url)
    if not parts:
        return None
    if parts[0].lower() in GITHUB_PLATFORM_ROUTES:
        return None
    if len(parts) >= 2:
        return f"{parts[0]}/{parts[1].removesuffix('.git')}"
    return parts[0]
