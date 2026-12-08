"""RAG workflow — Recursive Autonomous Grind on top of the existing hunt pipeline.

RAG is NOT a parallel workflow. It reuses ``hunter.workflow.pipeline.run_scan``
and the daemon queue: it keeps the queue at a high-water mark, turns findings
into follow-up hunts (4 per finding), and never lets the daemon go idle while
the time budget lasts.
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse, urlunparse

from hunter._daemon_shim import (
    drain_daemon,
    enqueue_task,
    queue_dir,
    start_daemon,
    stop_flag_path,
)
from hunter.kernel.findings import Finding
from hunter.kernel.ledger import Ledger
from hunter.runtime_paths import RuntimePaths
from hunter.tools.scope import ScopeSet

__all__ = [
    "STATE_LOCK",
    "RagConfig",
    "RagLoop",
    "derive_child_targets",
    "existing_targets",
    "finding_was_observed",
    "followed_findings",
    "mark_followed",
    "normalize_finding_target",
    "observed_urls",
    "update_rag_state",
    "wonder_followups",
]


def _state_path(state_dir: Path) -> Path:
    return Path(state_dir) / "rag-state.json"


# Process-wide re-entrant lock for the shared rag-state file. ``save_rag_state``
# writes atomically via os.replace, but the load-modify-save sequence is not
# atomic on its own — a parallel multi-target fan-out needs this to avoid a
# lost update. Re-entrant so helper composition never self-deadlocks.
STATE_LOCK = threading.RLock()


def load_rag_state(state_dir: Path) -> dict[str, Any]:
    path = _state_path(state_dir)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        return {"followed": [], "cycle": 0, "last_ts": None, "last_finding_count": 0}
    if not isinstance(data, dict):
        return {"followed": [], "cycle": 0, "last_ts": None, "last_finding_count": 0}
    data.setdefault("followed", [])
    data.setdefault("cycle", 0)
    data.setdefault("last_ts", None)
    data.setdefault("last_finding_count", 0)
    return data


def save_rag_state(state_dir: Path, state: dict[str, Any]) -> None:
    path = _state_path(state_dir)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f"{path.name}.{id(state)}.tmp")
    tmp.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")
    import os

    os.replace(tmp, path)


def existing_targets(state_dir: Path) -> set[str]:
    """All targets already in the queue (task/claimed/done)."""
    folder = queue_dir(state_dir)
    folder.mkdir(parents=True, exist_ok=True)
    targets: set[str] = set()
    for path in folder.glob("*.json"):
        try:
            import json as _json

            data = _json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeDecodeError):
            continue
        if isinstance(data, dict) and data.get("target"):
            targets.add(str(data["target"]))
    return targets


def update_rag_state(state_dir: Path, mutate) -> dict[str, Any]:
    """Atomically load, mutate, and persist the shared rag-state.

    The read-modify-write must happen as ONE critical section: ``save_rag_state``
    writes via ``os.replace`` (so each individual write is atomic) but two
    threads loading the same snapshot then saving would lose one another's
    updates. Pass a callback that edits the state dict in place.
    """
    with STATE_LOCK:
        state = load_rag_state(state_dir)
        result = mutate(state)
        save_rag_state(state_dir, state)
        return state if result is None else result


def followed_findings(state_dir: Path) -> set[str]:
    return {str(x) for x in (load_rag_state(state_dir).get("followed") or [])}


def mark_followed(state_dir: Path, finding_id: str) -> None:
    def _add(state: dict[str, Any]) -> None:
        followed = [str(x) for x in (state.get("followed") or [])]
        if finding_id not in followed:
            followed.append(finding_id)
        state["followed"] = followed

    update_rag_state(state_dir, _add)


def normalize_finding_target(finding: Finding, origin: str) -> str | None:
    """Turn a finding endpoint into an in-scope absolute URL (best effort)."""
    endpoint = str(getattr(finding, "endpoint", "") or "").strip()
    if not endpoint:
        return None
    # Already absolute.
    if "://" in endpoint:
        return endpoint
    # Relative path -> attach to origin.
    base = origin.rstrip("/")
    if endpoint.startswith("/"):
        return f"{base}{endpoint}"
    # Bare host or path without leading slash: try origin + /.
    return f"{base}/{endpoint.lstrip('/')}"


def derive_child_targets(finding: Finding, scope: ScopeSet, origin: str) -> list[str]:
    """Deterministic in-scope child targets derived from a finding endpoint."""
    # Dir-mode origins (a filesystem path, not a URL) have no meaningful
    # endpoint concatenation — fail closed to an empty target list.
    if not origin.lower().startswith(("http://", "https://")):
        return []
    target = normalize_finding_target(finding, origin)
    if not target:
        return []
    out: list[str] = []
    try:
        scope.check_url(target)
    except Exception:  # noqa: BLE001
        return []
    out.append(target)
    # A few deterministic siblings (path parent) when applicable.
    parsed = urlparse(target)
    path = parsed.path or "/"
    if path not in ("", "/"):
        parent = path.rstrip("/").rsplit("/", 1)[0] or "/"
        if parent != path:
            sibling = urlunparse((parsed.scheme, parsed.netloc, parent, "", parsed.query, ""))
            try:
                scope.check_url(sibling)
                if sibling != target:
                    out.append(sibling)
            except Exception:  # noqa: BLE001
                pass
    # Dedup preserve order.
    seen: set[str] = set()
    uniq: list[str] = []
    for t in out:
        if t not in seen:
            seen.add(t)
            uniq.append(t)
    return uniq


def _parse_json_list(text: str) -> list[str]:
    text = (text or "").strip()
    if text.startswith("```"):
        # strip markdown fence
        lines = text.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        text = "\n".join(lines).strip()
    # Find a JSON array anywhere in the text.
    start = text.find("[")
    end = text.rfind("]")
    if start != -1 and end != -1 and end > start:
        text = text[start : end + 1]
    try:
        data = json.loads(text)
    except (ValueError, json.JSONDecodeError):
        return []
    if not isinstance(data, list):
        return []
    return [str(x).strip() for x in data if str(x).strip()]


def observed_urls(exchanges: list[dict[str, Any]]) -> set[str]:
    """Every URL this run actually requested, as a set of normalised strings.

    ``Ledger.evidence()`` returns ``http_exchange`` rows whose payload carries
    the request the harness itself made. This is the ONLY source an LLM-planned
    follow-up target may be drawn from: a path that appears in no exchange is
    a path the hunt never visited, so it is a guess, not a lead.
    """
    seen: set[str] = set()
    for row in exchanges or []:
        if not isinstance(row, dict):
            continue
        if str(row.get("kind", "")) != "http_exchange":
            continue
        data = row.get("data") or {}
        if not isinstance(data, dict):
            continue
        url = str(data.get("url") or "").strip()
        if not url:
            continue
        seen.add(_normalize_url(url))
    return seen


def _normalize_url(url: str) -> str:
    """Scheme/host/path identity, ignoring query and fragment.

    A follow-up proposal is about WHERE to look, not which parameters were
    tried, so ``/x?a=1`` and ``/x?a=2`` are the same surface. Comparing on
    path alone is what makes the observed-set check stable.
    """
    try:
        parsed = urlparse(url.strip())
    except ValueError:
        return url.strip()
    if not parsed.scheme or not parsed.netloc:
        return url.strip()
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path or "/", "", "", ""))


def _observed_urls_for_state(state_dir: Path) -> set[str]:
    """All http_exchange URLs in the ledger, read-only, never raising."""
    try:
        ledger = Ledger(RuntimePaths.resolve(state=state_dir, migrate=False).ledger)
    except Exception:  # noqa: BLE001 — an unreadable ledger must not kill the cycle
        return set()
    try:
        return observed_urls(ledger.evidence())
    except Exception:  # noqa: BLE001
        return set()
    finally:
        with contextlib.suppress(Exception):
            ledger.close()


def finding_was_observed(finding: Finding, origin: str, observed: set[str]) -> bool:
    """True when THIS hunt actually requested the surface the finding is about.

    ``Ledger.findings()`` is global — it returns every finding in the database,
    from every target and every past run. The vault demo app (hunter/vault/
    server.py) plants a real ``POST /transfer`` finding, so on a shared state
    directory the RAG feeder reads that finding back and hands it to the
    planner as if it were about the current target. Concatenating that
    finding's endpoint onto the current origin fabricates
    ``https://airvpn.org/transfer`` — a route the target never had and the run
    never visited.

    The guard is evidence, not heuristics: the finding's endpoint, resolved
    against this run's origin, must be a URL this run actually requested.
    An unknown endpoint (no exchange ever visited it) is never a lead.
    """
    if not observed:
        # Nothing has been requested yet — no finding can be shown to be real.
        return False
    endpoint = str(getattr(finding, "endpoint", "") or "").strip()
    if not endpoint or endpoint == ".":
        return False
    if not origin.lower().startswith(("http://", "https://")):
        # A repo/dir origin has no URL surface; nothing can be observed.
        return False
    if "://" in endpoint:
        resolved = endpoint
    else:
        base = origin.rstrip("/")
        resolved = f"{base}{endpoint}" if endpoint.startswith("/") else f"{base}/{endpoint}"
    return _normalize_url(resolved) in observed


def wonder_followups(
    provider: Any,
    finding: Finding,
    scope: ScopeSet,
    origin: str,
    observed: set[str] | None = None,
) -> list[str]:
    """Ask the LLM (utility tier) for up to 4 in-scope follow-up targets.

    Every returned URL must be one this run OBSERVED (its scheme/host/path
    appears in a stored ``http_exchange``). The LLM may recombine and rank
    what the hunt actually touched; it may NOT invent paths. Without that
    constraint the utility tier answers "propose 4 follow-up URLs" with
    DeFi-shaped guesses — ``/transfer?amount=100``, ``/withdraw``,
    ``/deposit``, ``/admin/transfer`` — and the RAG loop then enqueued those
    guesses as real hunt targets, producing runs against hosts that have no
    such route (airvpn.org/transfer, ipleak.net/deposit, ...). The scope gate
    cannot catch it: the invented path is on an in-scope HOST, so it passes.

    ``observed=None`` (the default) disables the check — the deterministic
    feeder with no provider never reaches here, and unit tests that exercise
    the prompt/parse path directly stay representative of the old behaviour.
    """
    from hunter.agent.soul import CORE_IDENTITY
    if provider is None:
        return []
    endpoint = str(getattr(finding, "endpoint", "") or "")
    title = str(getattr(finding, "title", "") or "")
    severity = getattr(getattr(finding, "severity", None), "value", str(getattr(finding, "severity", "")))
    observed_norm = {_normalize_url(u) for u in (observed or set())}
    allowed = ", ".join(sorted(scope.allowed_hosts))
    messages = [
        {
            "role": "system",
            "content": (
                f"{CORE_IDENTITY}\n\n"
                "You are a security-hunt planner. Given one finding, choose which of "
                "the URLs this run ALREADY VISITED deserve a deeper pass (deeper "
                "variants, siblings, parameters). You may ONLY return URLs that appear "
                "in the Observed URLs list below. Never invent, guess, or construct a "
                "path that is not in that list. Return ONLY a JSON array of at most 4 "
                "strings. If nothing observed is worth a deeper pass, return []."
            ),
        },
        {
            "role": "user",
            "content": (
                f"Finding: {title}\nSeverity: {severity}\nEndpoint: {endpoint}\n"
                f"Origin: {origin}\nAllowed hosts: {allowed}\n"
                "Observed URLs (the only ones you may return):\n"
                + ("\n".join(f"- {u}" for u in sorted(observed_norm)) or "(none)")
                + "\nReturn a JSON array of at most 4 URLs from that list."
            ),
        },
    ]
    try:
        turn = provider.complete("utility", messages, budget=None)
    except Exception:  # noqa: BLE001
        return []
    text = getattr(turn, "text", "") or ""
    candidates = _parse_json_list(text)
    out: list[str] = []
    seen: set[str] = set()
    for cand in candidates:
        cand = str(cand).strip()
        if not cand:
            continue
        # 1) scope: a proposal on an unapproved host is refused outright.
        try:
            scope.check_url(cand)
        except Exception:  # noqa: BLE001
            continue
        # 2) evidence: a proposal the run never visited is a guess, not a
        #    lead — drop it instead of hunting an invented endpoint.
        if observed_norm and _normalize_url(cand) not in observed_norm:
            continue
        cand_key = _normalize_url(cand)
        if cand_key in seen:
            continue
        seen.add(cand_key)
        out.append(cand)
        if len(out) >= 4:
            break
    return out


def _local_scope(local_root: str, parent: ScopeSet) -> ScopeSet:
    """Scope for hunting a cloned tree: the clone root, still inside the parent set.

    A clone lives in /tmp, not on the authorized host, so it needs its own
    ``local_roots`` entry — otherwise the scope gate blocks every local read and
    the source audit sees nothing. The parent's hosts are carried over so any
    lookup the audit still performs stays inside the approved set.
    """
    return ScopeSet(
        allowed_hosts=parent.allowed_hosts,
        allow_subdomains=parent.allow_subdomains,
        name=f"{parent.name}+clone",
        local_roots=(str(local_root),),
        exclude_hosts=parent.exclude_hosts,
        allow_private_ips=parent.allow_private_ips,
    )


@dataclass
class RagConfig:
    state_dir: Path
    target: str
    scope: ScopeSet
    engine: str = "llm"
    time_budget_s: float = 6 * 3600
    # Wall-clock slice for ONE child hunt. Every enqueued task gets this as both
    # its max_wall and its min_time floor, so a child works the whole slice
    # instead of yielding after a few minutes. Keep it well under
    # time_budget_s so one wedged child cannot monopolise the queue.
    child_time_s: float = 20 * 60
    interval_s: float = 45.0
    high_water: int = 8
    max_seed_variants: int = 8
    dry_run: bool = False
    once: bool = False
    manage_daemon: bool = True
    #: Run each child hunt in-process instead of queueing it. The daemon was
    #: removed, so ``enqueue_task``/``drain_daemon`` are no-ops — a queued task
    #: is a task that never runs. This is what makes a daemon-free ``hunt``
    #: actually hunt instead of exiting 0 over an untouched ledger.
    run_inline: bool = False
    provider: Any = None
    #: Auto deep-dive loop caps. Each RAG cycle live-probes findings and
    #: discovers new surface from the responses; these bound the work so one
    #: cycle cannot monopolise the hunt.
    max_deepdive_rounds: int = 6
    max_deepdive_probes: int = 300


class RagLoop:
    def __init__(self, config: RagConfig) -> None:
        self.config = config
        self.state_dir = Path(config.state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)

    def _ledger(self) -> Ledger:
        db = RuntimePaths.resolve(state=self.state_dir, migrate=False).ledger
        return Ledger(db)

    def _origin(self) -> str:
        parsed = urlparse(self.config.target)
        if parsed.scheme and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}"
        return self.config.target.rstrip("/")

    def _task_scope(self) -> dict[str, Any]:
        """The approved scope, serialized so NOTHING is lost in transit.

        This used to be a hand-rolled three-key dict (name / hosts /
        allow_subdomains). Anything a consumer later rebuilt from it —
        :func:`hunter.tools.scope.scope_from_summary`, the queue's own
        ``scope_from_manifest`` on a materialised manifest, the daemon-era
        worker — silently dropped ``exclude_hosts``, ``local_roots`` and
        ``allow_private_ips``, so an operator's explicit exclusions vanished
        downstream and an excluded host could be hunted again.

        ``ScopeSet.summary()`` is the canonical serialization and
        ``scope_from_summary()`` is its exact inverse (the prior fix made it
        round-trip ``allow_private_ips`` / ``exclude_hosts``), so building the
        task payload from it makes the manifest authoritative end to end: what
        the operator approved at ``--scope`` is what every child hunt enforces.
        """
        scope = self.config.scope
        summary = getattr(scope, "summary", None)
        if callable(summary):
            data = summary()
            if isinstance(data, dict):
                return dict(data)
        # Defensive fallback for a duck-typed scope without summary():
        # preserve at least the fields the old dict carried.
        return {
            "name": str(getattr(scope, "name", "scope")),
            "hosts": sorted(getattr(scope, "allowed_hosts", ()) or ()),
            "allow_subdomains": bool(getattr(scope, "allow_subdomains", False)),
            "exclude_hosts": sorted(getattr(scope, "exclude_hosts", ()) or ()),
            "local_roots": list(getattr(scope, "local_roots", ()) or ()),
            "allow_private_ips": bool(getattr(scope, "allow_private_ips", False)),
        }

    def _discover_github_repos(self, org: str, existing: set[str], limit: int = 30) -> list[str]:
        """List a GitHub org's repos via the public API (unauth: 60 req/h).

        A GitHub ORG target has no meaningful web surface — the audit surface is
        the SOURCE CODE of its repos. Scraping the org page yields only platform
        links (/login, /features, /events), which is exactly how a Shopify hunt
        spent an hour crawling GitHub's own login page.

        Returns repo URLs not already queued. Network/auth failures return [] so
        the caller falls back to the normal crawl (never crashes the cycle).
        """
        import urllib.request

        url = f"https://api.github.com/orgs/{org}/repos?per_page=100&sort=pushed"
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "hunteros-audit"}
        token = os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN")
        if token:
            headers["Authorization"] = f"Bearer {token}"
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=20) as resp:
                data = json.loads(resp.read().decode("utf-8", "replace"))
        except Exception as exc:  # noqa: BLE001 — discovery is an aid, never fatal
            _rag_log(f"[rag] repo discovery failed for {org}: {type(exc).__name__}: {exc}")
            return []

        repos = data if isinstance(data, list) else (data.get("repos") or data.get("items") or [])
        out: list[str] = []
        for repo in repos[:limit]:
            if not isinstance(repo, dict):
                continue
            # full_name is the only trustworthy field ("org/repo"). A bare
            # "name" would mint github.com/<repo> — an ORG-shaped URL for a repo,
            # which then gets treated as a different audit target entirely.
            full_name = repo.get("full_name")
            if not full_name or "/" not in str(full_name):
                continue
            if repo.get("archived") or repo.get("fork"):
                continue
            repo_url = f"https://github.com/{full_name}"
            if repo_url in existing or repo_url in out:
                continue
            out.append(repo_url)
        _rag_log(f"[rag] repo discovery: {org} -> {len(out)} repo(s) queued")
        return out

    def _seed_github_org(self) -> str | None:
        """The org when the SEED target is a GitHub org (one path segment)."""
        try:
            p = urlparse(self.config.target or "")
        except Exception:  # noqa: BLE001
            return None
        if p.netloc.lower() not in ("github.com", "www.github.com"):
            return None
        parts = [s for s in p.path.split("/") if s]
        if len(parts) == 1:
            return parts[0]
        return None

    def _enqueue(self, target: str, parent_finding_id: str | None = None) -> bool:
        from hunter._daemon_shim import _validate_hunt_task

        task = {
            "target": str(target),
            "scope": self._task_scope(),
            "engine": str(self.config.engine),
            "max_wall_seconds": float(self.config.time_budget_s),
            "max_cost_usd": 0.0,
            # A RAG child must not carry the FULL remaining budget as its own
            # max_wall: one stuck child would then monopolise the queue for the
            # whole mandate. Give it a slice, and give it the same slice as a
            # min-time floor so it actually uses it instead of calling
            # finish_scan after three minutes (floor 0.0 used to mean "no
            # floor", so children stopped as soon as the model felt done).
            "max_iterations": 0,
        }
        slice_s = min(
            float(self.config.time_budget_s),
            float(self.config.child_time_s) if self.config.child_time_s else float(self.config.time_budget_s),
        )
        # time_budget_s == 0 means unlimited — treat as infinity for the slice.
        if slice_s <= 0:
            slice_s = float("inf")
        task["max_wall_seconds"] = slice_s
        task["min_wall_seconds"] = slice_s
        if parent_finding_id:
            task["parent_finding_id"] = str(parent_finding_id)
        try:
            _validate_hunt_task(task)
        except ValueError:
            return False
        if self.config.dry_run:
            print(f"[dry-run] would enqueue {target}")
            return True
        if self.config.run_inline:
            return self._run_inline(target, task)
        try:
            enqueue_task(self.state_dir, task)
        except Exception:  # noqa: BLE001
            return False
        return True

    def _clone_github_repo(self, target: str) -> str | None:
        """Clone a GitHub repo target and return the local directory.

        Source audit means reading code, not GET-ing github.com. A repo URL is
        cloned shallow into /tmp and the clone is what gets hunted. Returns None
        when the URL is not a repo or the clone failed (caller falls back).

        Classification is shared with the prompt builder (hunter.agent.github_url)
        so a platform page like github.com/events/foo/bar is never mistaken for a
        repo and cloned — that produced a real rc=128 failure in the Shopify run.
        """
        import subprocess

        from hunter.agent.github_url import REPO as _REPO_KIND, kind_of as _gh_kind, platform as _gh_platform

        if _gh_kind(target) != _REPO_KIND:
            return None
        _name = _gh_platform(target)
        if not _name or "/" not in _name:
            return None
        org, repo = _name.split("/", 1)
        safe = "".join(c if c.isalnum() or c in "-_." else "_" for c in f"{org}-{repo}")
        dest = Path("/tmp") / f"audit-{safe}"
        if dest.is_dir() and any(dest.iterdir()):
            _rag_log(f"[rag] clone: reusing {dest}")
            return str(dest)
        clone_url = f"https://github.com/{org}/{repo}.git"
        try:
            proc = subprocess.run(
                ["git", "clone", "--depth", "1", "--single-branch", clone_url, str(dest)],
                capture_output=True, text=True, timeout=180,
            )
        except Exception as exc:  # noqa: BLE001 — clone must never kill the loop
            _rag_log(f"[rag] clone failed {clone_url}: {type(exc).__name__}: {exc}")
            return None
        if proc.returncode != 0:
            _rag_log(
                f"[rag] clone failed {clone_url} (rc={proc.returncode}): "
                f"{(proc.stderr or '').strip()[:160]}"
            )
            return None
        _rag_log(f"[rag] clone OK {clone_url} -> {dest}")
        return str(dest)

    def _run_inline(self, target: str, task: dict) -> bool:
        """Run one child hunt in-process — no daemon, no queue.

        The pre-daemon-removal code parked the task in ``<state>/daemon/queue/``
        and relied on a supervisor to drain it. With the daemon gone that queue
        is a black hole, so a hunt could report success having scanned nothing.
        Run the child here and let its findings land in the ledger immediately.

        A GitHub REPO child is cloned first and the CLONE is hunted: the audit
        surface is the source code, and GET-ing github.com would only crawl
        GitHub's own pages.
        """
        from hunter.hunt import run_hunt

        slice_s = float(task.get("max_wall_seconds") or 0.0)
        budget = None
        if slice_s > 0 and slice_s != float("inf"):
            from hunter.llm.budget import RunBudget

            budget = RunBudget(wall_seconds=slice_s, max_cost_usd=0.0, max_iterations=0 if slice_s == float("inf") else max(1, int(slice_s / 30)))

        hunt_target = target
        clone_root = self._clone_github_repo(target)
        if clone_root:
            hunt_target = clone_root
        try:
            outcome = run_hunt(
                hunt_target,
                scope=self.config.scope if not clone_root else _local_scope(clone_root, self.config.scope),
                engine_name=str(self.config.engine),
                state_dir=self.state_dir,
                budget=budget,
            )
        except Exception as exc:  # noqa: BLE001 — one bad child must not kill the loop
            _rag_log(f"[rag] inline child failed {target}: {type(exc).__name__}: {exc}")
            return False
        _rag_log(
            f"[rag] inline child {target} -> exit={outcome.exit_code} "
            f"findings={outcome.findings} run={outcome.run_id or 'none'}"
        )
        # exit_code 2 = findings, 0 = clean; both mean the child actually ran.
        return outcome.exit_code in (0, 2)

    def _deep_dive_pass(self) -> dict[str, Any] | None:
        """Auto deep-dive: prove/disprove every finding on the live wire, then
        feed any newly discovered in-scope surfaces back as child targets.

        This is the enforcement half of the report discipline: a candidate is not
        a real finding until a fresh request shows it. Runs as a best-effort pass
        inside the RAG cycle — if it errors, the cycle continues (findings still
        feed the normal child planner).
        """
        from hunter.verify.deepdive import deep_dive_loop

        ledger = self._ledger()
        try:
            findings = ledger.findings()
            if not findings:
                return None
            in_scope = list(self.config.scope.allowed_hosts)
            result = deep_dive_loop(
                findings,
                max_rounds=self.config.max_deepdive_rounds,
                max_probes=self.config.max_deepdive_probes,
                in_scope_hosts=in_scope,
                base_url=self.config.target,
            )
        except Exception as exc:  # noqa: BLE001 — deep-dive must never break the cycle
            _rag_log(f"[rag] deep-dive pass errored: {type(exc).__name__}: {exc}")
            return None
        finally:
            with contextlib.suppress(Exception):
                ledger.close()

        exploitable = result.get("exploitable") or []
        for r in exploitable:
            _rag_log(
                f"[rag] DEEP-DIVE EXPLOITABLE {r.get('finding_id')} "
                f"({r.get('klass')}) — {r.get('reason')}"
            )
        vc = result.get("verdict_counts", {})
        _rag_log(
            f"[rag] deep-dive pass: rounds={result.get('rounds')} "
            f"probes={result.get('probes')} "
            f"exploitable={vc.get('EXPLOITABLE',0)} "
            f"not_exploitable={vc.get('NOT EXPLOITABLE',0)} "
            f"unverifiable={vc.get('UNVERIFIABLE',0)}"
        )
        return result

    def _coverage_status(self, findings: list[Any], existing: set[str]) -> dict[str, Any]:
        """Confirm whether every known surface has actually been hunted.

        The loop must never stop just because a cycle found nothing: an empty
        cycle is a probability miss, not proof of absence. But the operator does
        need to KNOW whether the surface is exhausted, so every cycle records:

        - surfaces_known   : every URL the run has touched (queue + findings)
        - surfaces_planned : function surface candidates not yet hunted
        - exhausted        : True when nothing in-scope remains unhunted
        """
        scope_hosts = sorted(self.config.scope.allowed_hosts)
        touched = {str(t) for t in existing}
        for f in findings:
            ep = str(getattr(f, "endpoint", "") or "")
            if ep:
                touched.add(ep)

        # Host-level presence: a finding at /api/v1 already proves the HOST was
        # hunted. Comparing exact URLs would keep reporting a host as "unhunted"
        # forever after its root had been walked.
        touched_hosts: set[str] = set()
        for t in touched:
            try:
                host = urlparse(t).hostname
            except Exception:  # noqa: BLE001
                host = None
            if host:
                touched_hosts.add(host.lower())

        unhunted_hosts = [h for h in scope_hosts if h.lower() not in touched_hosts]

        return {
            "surfaces_known": len(touched),
            "unhunted_hosts": unhunted_hosts,
            "exhausted": not unhunted_hosts,
        }

    def _cycle(self) -> list[str]:
        """One feeder cycle. Returns list of enqueued targets."""
        enqueued: list[str] = []
        # Read-once snapshot for decision making only. Persisted counters are
        # merged at the end via update_rag_state so a parallel target's update
        # is never overwritten by our stale snapshot.
        state = load_rag_state(self.state_dir)
        followed = {str(x) for x in (state.get("followed") or [])}
        existing = existing_targets(self.state_dir)

        ledger = self._ledger()
        try:
            findings = ledger.findings()
        except Exception:  # noqa: BLE001
            findings = []
        finally:
            with contextlib.suppress(Exception):
                ledger.close()

        # What this hunt has actually PUT ON THE WIRE. The LLM planner may only
        # propose follow-ups among these; a path in no stored exchange is a
        # guess. Without this bound the utility tier answered "propose 4
        # follow-up URLs" with invented DeFi routes (/transfer, /withdraw,
        # /deposit, /admin/transfer), and because they sit on in-scope HOSTS
        # the scope gate let them through — the RAG loop then ran full hunts
        # against airvpn.org/transfer, ipleak.net/deposit and friends.
        observed = _observed_urls_for_state(self.state_dir)

        # Cross-run containment: `Ledger.findings()` is GLOBAL (no run filter),
        # so it hands back findings from every target and every past run in
        # this state directory. A finding whose own endpoint was never
        # requested by THIS run is not a lead for it — the vault demo's
        # `POST /transfer` was how airvpn.org/transfer was born. Drop those
        # before the planner can see them.
        origin_now = self._origin()
        findings = [
            f
            for f in findings
            if finding_was_observed(f, origin_now, observed)
        ]

        pending = len(list(queue_dir(self.state_dir).glob("task-*.json")))

        # Smart scheduling. The old rule was a flat "4 hunters per finding",
        # which turns a few hundred candidates into a few thousand queued
        # hunts on a 2 GB box — the queue becomes its own denial of service.
        # The budget is sized from available memory and the existing backlog,
        # and each finding's allowance comes from its severity.
        from hunter.workflow.scheduler import plan_children, task_budget

        budget = task_budget(high_water=self.config.high_water, pending=pending)
        plan = plan_children(
            findings,
            followed=followed,
            existing=existing,
            budget=budget,
            high_water=self.config.high_water,
            pending=pending,
        )

        # Finding-driven work: allowance per finding, not a fixed four.
        for finding, allowance in plan:
            fid = str(getattr(finding, "id", "") or "")
            origin = self._origin()
            targets = list(
                wonder_followups(
                    self.config.provider, finding, self.config.scope, origin, observed=observed
                )
            )
            # Pad to the allowance with deterministic derivations when possible.
            if len(targets) < allowance:
                for t in derive_child_targets(finding, self.config.scope, origin):
                    if t not in targets:
                        targets.append(t)
                    if len(targets) >= allowance:
                        break
            # If still short, pad with the finding endpoint itself (already included) — stop.
            enqueued_for_finding = 0
            for target in targets:
                if pending >= budget.max_total_pending:
                    break
                if target in existing:
                    continue
                if self._enqueue(target, parent_finding_id=fid):
                    enqueued.append(target)
                    existing.add(target)
                    pending += 1
                    enqueued_for_finding += 1
            # Mark followed only when real work happened: children were
            # enqueued, or every derived target is already in the queue.
            already_queued = bool(targets) and all(t in existing for t in targets)
            if enqueued_for_finding > 0 or already_queued:
                mark_followed(self.state_dir, fid)
                followed.add(fid)

        # GitHub ORG discovery: once per run, replace the meaningless platform
        # crawl with the actual audit surface (the org's repos). Guarded by the
        # persisted "github_org_discovered" flag so it fires exactly once.
        _org = self._seed_github_org()
        if _org and not state.get("github_org_discovered"):
            for repo_url in self._discover_github_repos(_org, existing):
                if pending >= budget.max_total_pending:
                    break
                if self._enqueue(repo_url):
                    enqueued.append(repo_url)
                    existing.add(repo_url)
                    pending += 1
            update_rag_state(
                self.state_dir,
                lambda latest: latest.__setitem__("github_org_discovered", True),
            )

        # High-water guard: fill with REAL scope targets, not the seed URL
        # wearing a query-string hat. `?rag-cycle=N` dials the same endpoint
        # N times with a junk parameter — that is not hunting, it is a
        # self-inflicted DoS on our own budget. Every host in the approved
        # scope is a legitimate target; walk them instead.
        origin = self._origin()
        cycle = int(state.get("cycle", 0) or 0)
        # Dedup on (scheme, host), not the raw string: `http://example.com`
        # and `https://example.com/` are the same host, and a string-set
        # would happily queue both.
        seen_hosts = {
            (urlparse(t).scheme, urlparse(t).hostname or "")
            for t in existing
        }
        for host in sorted(self.config.scope.allowed_hosts):
            if pending >= budget.max_total_pending:
                break
            if cycle >= self.config.max_seed_variants:
                break
            candidate = f"https://{host}/"
            if ("https", host) in seen_hosts:
                continue  # already queued under either scheme
            try:
                self.config.scope.check_url(candidate)
            except Exception:  # noqa: BLE001
                continue
            if self._enqueue(candidate):
                cycle += 1
                enqueued.append(candidate)
                existing.add(candidate)
                seen_hosts.add(("https", host))
                pending += 1

        def _persist(latest: dict[str, Any]) -> None:
            latest["cycle"] = max(int(latest.get("cycle", 0) or 0), cycle)
            latest["last_ts"] = time.time()
            latest["last_finding_count"] = len(findings)
            cov = self._coverage_status(findings, existing)
            latest["coverage"] = cov
            latest["exhausted"] = cov.get("exhausted", False)

        update_rag_state(self.state_dir, _persist)
        return enqueued

    def run(self) -> int:
        if self.config.manage_daemon and not self.config.dry_run:
            # A daemon that fails to start must be LOUD. Swallowing it here
            # produced a RAG loop that enqueued tasks into a queue nothing
            # was consuming — the operator saw a running process and an
            # idle ledger with no way to tell which half was broken.
            try:
                from hunter._daemon_shim import daemon_running

                running, detail = daemon_running(self.state_dir)
                if not running:
                    start_daemon(
                        self.state_dir,
                        target=self.config.target,
                        scope=self.config.scope,
                        engine=self.config.engine,
                        max_wall_seconds=float(self.config.time_budget_s),
                        max_cost_usd=0.0,
                        # The daemon-level floor governs how long the SUPERVISOR
                        # keeps refilling the queue; it is not a per-task floor
                        # (each task carries its own, see _enqueue). Passing 0
                        # here made the whole RAG mandate yield to the first
                        # quiet cycle.
                        min_wall_seconds=float(self.config.time_budget_s),
                        force=False,
                    )
                    running, detail = daemon_running(self.state_dir)
                    if not running:
                        _rag_log(
                            f"[rag] BLOCKED: daemon did not start ({detail}) — "
                            f"tasks will be queued but nothing will run them. "
                            f"check: hunt status --state {self.state_dir}"
                        )
                        return 3
            except Exception as exc:  # noqa: BLE001
                _rag_log(f"[rag] BLOCKED: daemon start raised {type(exc).__name__}: {exc}")
                return 3

        # time_budget_s == 0 means unlimited — no deadline.
        deadline = time.monotonic() + float(self.config.time_budget_s) if self.config.time_budget_s > 0 else float("inf")
        last_finding_count = 0
        cycles = 0
        total_enqueued = 0
        self.cycles = 0            # mirrored for summary() — run() may exit early
        self.total_enqueued = 0
        while True:
            if stop_flag_path(self.state_dir).exists():
                _rag_log(f"[rag] stop flag present — winding down after {cycles} cycle(s)")
                break
            if time.monotonic() >= deadline:
                break
            enqueued = self._cycle()
            cycles += 1
            total_enqueued += len(enqueued)
            # Track new findings for the closing report.
            try:
                ledger = self._ledger()
                current_count = len(ledger.findings())
                ledger.close()
            except Exception:  # noqa: BLE001
                current_count = last_finding_count
            delta = current_count - last_finding_count
            last_finding_count = current_count
            self.cycles = cycles
            self.total_enqueued = total_enqueued

            # Every cycle reports itself. A silent loop is indistinguishable
            # from a dead one, and the operator cannot tell "nothing found"
            # from "nothing ran" without it.
            pending = len(list(queue_dir(self.state_dir).glob("task-*.json")))
            line = (f"[rag] cycle {cycles}: enqueued={len(enqueued)} "
                    f"pending={pending} findings={current_count}")
            if delta > 0:
                line += f" (+{delta} new)"
            _rag_log(line)

            # Coverage confirmation: report whether every known surface has
            # been hunted. Exhaustion NEVER stops the loop — an empty cycle is
            # a probability miss, not proof of absence, so hunting continues
            # until the wall clock runs out.
            try:
                cov = load_rag_state(self.state_dir).get("coverage") or {}
                if cov:
                    unhunted = cov.get("unhunted_hosts") or []
                    _rag_log(
                        f"[rag] coverage: known={cov.get('surfaces_known', 0)} "
                        f"exhausted={'yes' if cov.get('exhausted') else 'no'}"
                        + (f" unhunted={','.join(unhunted)}" if unhunted else "")
                    )
            except Exception:  # noqa: BLE001 — never break the cycle
                pass

            # Auto deep-dive: prove/disprove findings on the live wire, discover
            # new surface, feed it back as child targets. Best-effort — never
            # blocks the cycle.
            if not self.config.dry_run:
                self._deep_dive_pass()

            # Idle-spin guard removed: LLM is probabilistic — each call can
            # produce a different result even on the same target. Looping
            # until the wall-time deadline gives more chances for a new finding.
            # The loop stops only on: stop flag, deadline, or once=True.

            if self.config.once:
                break
            # Sleep interval but wake on deadline.
            sleep_for = min(float(self.config.interval_s), max(0.0, deadline - time.monotonic()))
            if sleep_for <= 0:
                break
            time.sleep(sleep_for)

        # Deadline handling: drain, let in-flight finish.
        if not self.config.dry_run:
            with contextlib.suppress(Exception):
                drain_daemon(self.state_dir, timeout=15.0)

        # Closing summary, printed in EVERY mode including --once. Without it
        # a single-cycle run exits 0 with no output at all, which reads as
        # "nothing happened" whether or not tasks were queued.
        try:
            ledger = self._ledger()
            final_findings = len(ledger.findings())
            ledger.close()
        except Exception:  # noqa: BLE001
            final_findings = last_finding_count
        _rag_log(
            f"[rag] done: cycles={cycles} enqueued={total_enqueued} "
            f"findings={final_findings} state={self.state_dir}"
        )

        # Deadline reached. Report honestly rather than prompting for an
        # extension this loop cannot honour: the deadline is a monotonic
        # bound captured before the while-loop, so answering "y" here used
        # to fall into an empty branch and change nothing. The daemon is
        # left running (drained above) so the operator can re-run
        # `hunter rag` with a fresh --time if they want more.
        if not self.config.dry_run and not self.config.once:
            try:
                ledger = self._ledger()
                current_count = len(ledger.findings())
                ledger.close()
            except Exception:  # noqa: BLE001
                current_count = 0
            if current_count > 0:
                _rag_log(
                    f"waktu habis — {current_count} finding tercatat. "
                    f"daemon dibiarkan berjalan; jalankan `hunter hunt` lagi "
                    f"dengan --time lebih besar untuk melanjutkan."
                )
        return 0


    def summary(self) -> dict[str, Any]:
        """Facts about the last ``run()``: cycles, enqueued, findings.

        Returned rather than printed so ``hunt --json`` can emit it as the
        machine payload on stdout — the RAG path used to print nothing, which
        made every piped/CI consumer of ``hunt --json`` parse an empty stream.
        """
        try:
            ledger = self._ledger()
            findings = len(ledger.findings())
            ledger.close()
        except Exception:  # noqa: BLE001 — a read failure must not break output
            findings = 0
        return {
            "state_dir": str(self.state_dir),
            "cycles": getattr(self, "cycles", 0),
            "enqueued": getattr(self, "total_enqueued", 0),
            "findings": findings,
        }


def _rag_log(message: str) -> None:
    """Operator-facing RAG telemetry.

    Goes to stderr ALWAYS: stdout is the machine channel (``hunt --json``
    writes its payload there), and a progress line mixed into it makes the
    payload unparseable for every pipe/CI consumer.
    """
    print(message, file=sys.stderr, flush=True)


def run_rag(config: RagConfig) -> int:
    return RagLoop(config).run()
