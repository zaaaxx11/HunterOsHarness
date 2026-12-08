"""Planner B T1 — local readonly audit tools (search_files / read_file + skill linter).

No network, no approval. All paths are jailed via the state-dir resolver and
emit exactly one engine_event (even blocked/error paths). Secret shapes are
redacted before reaching the model.
"""

from __future__ import annotations

import re
import time
from pathlib import Path
from typing import Any

from hunter.kernel.redaction import redact_text

__all__ = [
    "ARCHIVE_READ_SPEC",
    "OUTCOME_TABLE",
    "READ_FILE_SPEC",
    "SEARCH_FILES_SPEC",
    "SEARCH_GLOB_SPEC",
    "SPEC_NAMES",
    "SPECS",
    "archive_read",
    "lint_skill_card",
    "read_file",
    "register_local_tools",
    "search_files",
    "search_glob",
]

FIVE = ("success", "blocked", "unavailable", "redacted", "truncated")

OUTCOME_TABLE: dict[str, tuple[str, ...]] = {
    "search_files": FIVE,
    "read_file": FIVE,
    "search_glob": FIVE,
    "archive_read": FIVE,
}

_MAX_FILE_BYTES = 1_048_576  # 1MB read cap
# A real Solidity file is 500-800 lines, so the default page is the whole
# file. The byte cap above is what actually bounds what reaches the model.
_DEFAULT_READ_LIMIT = 2000
_MAX_READ_LIMIT = 2000
_MAX_PATTERN_CHARS = 1000
_DEFAULT_MAX_HITS = 20

SEARCH_FILES_SPEC: dict[str, Any] = {
    "name": "search_files",
    "description": (
        "Fixed-string file search inside the run jail (regex opt-in). "
        "Results are jail-relative, bounded, redacted."
    ),
    "danger": "none",
    "parameters": {
        "type": "object",
        "properties": {
            "pattern": {"type": "string"},
            "root": {"type": "string"},
            "regex": {"type": "boolean"},
            "max_hits": {"type": "integer"},
        },
        "required": ["pattern"],
        "additionalProperties": False,
    },
}

READ_FILE_SPEC: dict[str, Any] = {
    "name": "read_file",
    "description": "Read one jailed file with offset/limit paging, 1MB cap, redacted.",
    "danger": "none",
    "parameters": {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "offset": {"type": "integer"},
            "limit": {"type": "integer"},
        },
        "required": ["path"],
        "additionalProperties": False,
    },
}

SPECS = (SEARCH_FILES_SPEC, READ_FILE_SPEC)
SPEC_NAMES = tuple(s["name"] for s in SPECS)

# R2-B B5 Web2 expansion: glob search + archive read.
SEARCH_GLOB_SPEC: dict[str, Any] = {
    "name": "search_glob",
    "description": "Jail-relative glob file search (fixed-string pattern). Escape attempts BLOCKED.",
    "danger": "none",
    "parameters": {
        "type": "object",
        "properties": {
            "glob": {"type": "string"},
            "pattern": {"type": "string"},
            "max_hits": {"type": "integer"},
        },
        "required": ["glob", "pattern"],
        "additionalProperties": False,
    },
}

ARCHIVE_READ_SPEC: dict[str, Any] = {
    "name": "archive_read",
    "description": "Read one archived file inside the jail (bounded, redacted).",
    "danger": "none",
    "parameters": {
        "type": "object",
        "properties": {
            "path": {"type": "string"},
            "archive": {"type": "string"},
        },
        "required": ["path", "archive"],
        "additionalProperties": False,
    },
}

WEB2_SPECS = (SEARCH_GLOB_SPEC, ARCHIVE_READ_SPEC)
WEB2_SPEC_NAMES = tuple(s["name"] for s in WEB2_SPECS)


def _tier(ctx: Any) -> str:
    try:
        return str((getattr(ctx, "config", {}) or {}).get("tier", "basic"))
    except Exception:
        return "basic"


class _MultiRoot:
    """Several allowed roots, behaving like one for containment checks.

    ``resolved != jail and jail not in resolved.parents`` is the containment
    test every local tool runs. A list of roots cannot answer it, so this
    wrapper does — and ``str()`` still yields a usable path for messages.
    """

    __slots__ = ("roots",)

    def __init__(self, roots: list[Path]) -> None:
        self.roots = tuple(roots)

    def contains(self, candidate: Path) -> bool:
        return any(candidate == r or r in candidate.parents for r in self.roots)

    def __str__(self) -> str:
        return str(self.roots[0])

    def __fspath__(self) -> str:
        return str(self.roots[0])


def _jail_roots(ctx: Any) -> tuple[Path, ...]:
    """Every root the local tools may read, in resolution order.

    ``_jail_dir`` returns a ``_MultiRoot`` when more than one is configured;
    this unwraps it so callers can iterate. A single root (or none) still
    yields a usable tuple.
    """
    jail = _jail_dir(ctx)
    if jail is None:
        return ()
    if isinstance(jail, _MultiRoot):
        return jail.roots
    return (jail,)


def _inside_any_root(path: Path, jail: Any) -> bool:
    """Containment against every configured root, not just the first."""
    if isinstance(jail, _MultiRoot):
        return jail.contains(path)
    return path == jail or jail in path.parents


def _resolve_against_roots(raw: str, jail: Any) -> Path | None:
    """Resolve ``raw`` against each root; return the first that exists.

    Used when the direct resolution lands outside every root — which is what
    happens when the agent writes an absolute path (correct for the project)
    while the jail's first root is the state dir.

    An ABSOLUTE path is checked for containment directly, never joined onto a
    root: joining ``/etc/passwd`` onto ``/state`` yields
    ``/state/etc/passwd``, which is inside the root and therefore "allowed" —
    a path that exists nowhere. The join only ever applies to a RELATIVE path.
    """
    text = str(raw)
    is_absolute = text.startswith(("/", "\\"))
    norm = _norm_seps(text).lstrip("/")
    if not norm or ".." in norm.split("/"):
        return None
    if is_absolute:
        try:
            candidate = Path("/" + norm).resolve()
        except (OSError, RuntimeError, ValueError):
            return None
        return candidate if _inside_any_root(candidate, jail) else None
    for root in _jail_roots_from(jail):
        try:
            candidate = (root / norm).resolve()
        except (OSError, RuntimeError, ValueError):
            continue
        if candidate == root or root in candidate.parents:
            return candidate
    return None


def _jail_roots_from(jail: Any) -> tuple[Path, ...]:
    if isinstance(jail, _MultiRoot):
        return jail.roots
    return (jail,)


def _relative_display(path: Path, jail: Any) -> str:
    """Path relative to whichever root contains it, for display in hits."""
    if isinstance(jail, _MultiRoot):
        for root in jail.roots:
            try:
                return path.relative_to(root).as_posix()
            except ValueError:
                continue
        raise ValueError("path is outside every root")
    return path.relative_to(jail).as_posix()


def _resolve_jailed(ctx: Any, raw_path: str) -> tuple[Path | None, Path | None, str | None]:
    """Resolve ``raw_path`` strictly inside the jail. Returns (jail, resolved, error_code)."""
    jail = _jail_dir(ctx)
    if jail is None:
        return None, None, "search.jail_violation"
    # An ABSOLUTE path is not automatically an escape. The old rule refused
    # every leading "/" outright, which blocked the target project itself on
    # a local hunt — the agent was told to audit /home/.../contracts and then
    # refused when it tried to read exactly that. Absolute paths are now
    # resolved and checked for containment like any other.
    is_absolute = raw_path.startswith(("/", "\\"))
    norm = _norm_seps(raw_path).lstrip("/")
    if not norm or re.match(r"^[a-zA-Z]:/", norm) or ".." in norm.split("/"):
        return jail, None, "blocked"
    # Keep the leading slash on an absolute path: stripping it turns
    # /home/.../contracts into the RELATIVE path home/.../contracts, which
    # then resolves against the cwd and fails containment for the wrong
    # reason.
    candidate = Path(("/" + norm) if is_absolute else f"{jail}/{norm}")
    try:
        resolved = candidate.resolve()
    except OSError:
        return jail, None, "blocked"
    if isinstance(jail, _MultiRoot):
        if not jail.contains(resolved):
            return jail, None, "blocked"
    elif resolved != jail and jail not in resolved.parents:
        return jail, None, "blocked"
    return jail, resolved, None


_NOISE_DIR_PARTS = frozenset({
    ".git", ".svn", ".hg", "node_modules", "__pycache__", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", "vendor", "vendored", "third_party",
    ".venv", "venv", "dist", "build", ".next", ".nuxt", "coverage",
    "docs", "doc", "documentation", "fixtures", "samples", "sample",
})
# NOTE: "examples" is deliberately NOT excluded. Real projects (Shopify
# Hydrogen) keep shipping application code under examples/ — the hydrogen
# example IS the framework's reference app, and skipping it blinds the audit.
_NOISE_SUFFIXES = (
    ".lock", ".min.js", ".min.css", ".map", ".pyc", ".so", ".dylib",
    "-lock.json", "-lock.yaml", "-lock.yml",
)
_NOISE_NAMES = frozenset({
    "readme", "readme.md", "license", "license.md", "licence",
    "changelog", "changelog.md", "changes.md", "contributing.md",
    "code_of_conduct.md", "security.md",
})


def _is_noise_path(path: Path) -> bool:
    """VCS metadata, vendored deps, lockfiles, docs — never the audit surface.

    A source audit that spends its budget reading `.git/hooks/*.sample`,
    `package-lock.json` or `README.md` ships nothing and (worse) lets the model
    cite a changelog grep as proof of a vulnerability. Excluding these at the
    glob step keeps the ranked file list honest.
    """
    parts = {p.lower() for p in path.parts}
    if parts & _NOISE_DIR_PARTS:
        return True
    name = path.name.lower()
    if name in _NOISE_NAMES:
        return True
    if name.startswith(("readme.", "license.", "licence.", "changelog.")):
        return True
    return name.endswith(_NOISE_SUFFIXES)


def search_glob(args: dict[str, Any], ctx: Any) -> dict[str, Any]:
    """Glob opt-in search: jail-relative glob, fixed-string match, redacted hits."""
    raw_glob = str(args.get("glob", "") or "")
    pattern = str(args.get("pattern", "") or "")
    max_hits = _clamp_hits(args.get("max_hits", _DEFAULT_MAX_HITS))

    def _blocked(code: str, msg: str) -> dict[str, Any]:
        _emit(ctx, "search_glob", {"code": code})
        return {"ok": False, "blocked": True, "code": code, "hits": [],
                "result_for_model": msg}

    jail = _jail_dir(ctx)
    if jail is None:
        return _blocked("search.jail_violation", "BLOCKED [search.jail_violation] no jail configured")
    if not pattern:
        _emit(ctx, "search_glob", {"code": "search.pattern_required"})
        return {"ok": False, "blocked": False, "code": "search.pattern_required",
                "hits": [], "result_for_model": "search requires non-empty 'pattern'"}
    norm = _norm_seps(raw_glob).lstrip("/")
    parts = norm.split("/") if norm else []
    # An ABSOLUTE glob is not automatically an escape. read_file accepts an
    # absolute path inside any root, and the agent that was told the project
    # lives at /home/.../smart-contracts naturally writes an absolute glob —
    # refusing it while the file it names is readable is an inconsistency the
    # agent pays for in wasted turns.
    #
    # But it is not automatically ALLOWED either: an absolute glob that
    # resolves outside every root is refused, not silently walked and filtered
    # afterwards. "ok with zero hits" reads as "nothing matched" to the agent,
    # which is a lie when the real answer is "that path is not yours".
    if not norm or re.match(r"^[a-zA-Z]:/", norm) or ".." in parts:
        return _blocked("search.jail_violation",
                        f"BLOCKED [search.jail_violation] glob escapes jail: {raw_glob!r}")
    if raw_glob.startswith(("/", "\\")):
        # Containment is checked on the RESOLVED glob, not on its first
        # segment: /home/simon/project/contracts/*.sol has the segment /home,
        # which is not the root, so a first-segment check refuses the very
        # path it should allow.
        try:
            glob_base = Path("/" + norm).resolve()
        except (OSError, RuntimeError, ValueError):
            glob_base = None
        if glob_base is None or not _inside_any_root(glob_base, jail):
            return _blocked("search.jail_violation",
                            f"BLOCKED [search.jail_violation] glob is outside the jail: {raw_glob!r}")
    hits: list[dict[str, Any]] = []
    try:
        # A multi-root jail has no single directory to glob from, so walk each
        # root and keep the hits. Globbing only the first root would silently
        # hide the target project when the state dir happens to be listed
        # first.
        #
        # An ABSOLUTE glob is walked from the filesystem root, not re-joined
        # onto each jail root: re-joining /home/.../contracts/*.sol onto
        # /state yields /state/home/.../contracts/*.sol, which matches
        # nothing, so the search silently returns zero hits.
        roots = jail.roots if isinstance(jail, _MultiRoot) else (jail,)
        glob_from = Path("/") if raw_glob.startswith(("/", "\\")) else None
        paths: list[Path] = []
        for root in roots:
            base = glob_from if glob_from is not None else root
            paths.extend(p for p in base.glob(norm) if p.is_file() and not _is_noise_path(p))
        paths.sort()
    except (OSError, ValueError):
        _emit(ctx, "search_glob", {"code": "search.io_error"})
        return {"ok": False, "blocked": False, "code": "search.io_error",
                "hits": [], "result_for_model": "glob walk failed"}
    for path in paths:
        if len(hits) >= max_hits:
            break
        try:
            if path.stat().st_size > _MAX_FILE_BYTES:
                continue
            try:
                rel = _relative_display(path, jail)
            except ValueError:
                continue
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for lineno, line in enumerate(text.splitlines(), start=1):
            if len(hits) >= max_hits:
                break
            if pattern in line:
                hits.append({"path": rel, "line": lineno, "text": redact_text(line.strip())[:300]})
    _emit(ctx, "search_glob", {"code": "ok", "hits": len(hits)})
    return {"ok": True, "blocked": False, "code": "ok", "hits": hits,
            "truncated": len(hits) >= max_hits,
            "result_for_model": f"{len(hits)} hit(s) for {pattern!r} in {raw_glob!r}"}


def archive_read(args: dict[str, Any], ctx: Any) -> dict[str, Any]:
    """Archived read: jail-contained, bounded at 8k, redacted."""
    raw_path = str(args.get("path", "") or "")
    archive = str(args.get("archive", "") or "")
    jail, resolved, err = _resolve_jailed(ctx, raw_path)
    if err is not None or resolved is None:
        _emit(ctx, "archive_read", {"code": "archive.jail_violation"})
        return {"ok": False, "blocked": True, "code": "archive.jail_violation",
                "text": "",
                "result_for_model": f"BLOCKED [archive.jail_violation] path escapes jail: {raw_path!r}"}
    if jail is None:
        _emit(ctx, "archive_read", {"code": "archive.jail_violation"})
        return {"ok": False, "blocked": True, "code": "archive.jail_violation",
                "text": "", "result_for_model": "BLOCKED [archive.jail_violation] no jail configured"}
    archive_name = _norm_seps(archive).lstrip("/")
    if not archive_name or ".." in archive_name.split("/"):
        _emit(ctx, "archive_read", {"code": "archive.jail_violation"})
        return {"ok": False, "blocked": True, "code": "archive.jail_violation",
                "text": "",
                "result_for_model": f"BLOCKED [archive.jail_violation] archive escapes jail: {archive!r}"}
    # No extraction engine in v1: read the archived member when the archive
    # path itself resolves inside the jail; a missing bundle is not_found.
    archive_path = Path(str(jail) + "/" + archive_name)
    try:
        archive_resolved = archive_path.resolve()
    except OSError:
        archive_resolved = None
    if archive_resolved is None or (archive_resolved != jail and jail not in archive_resolved.parents):
        _emit(ctx, "archive_read", {"code": "archive.jail_violation"})
        return {"ok": False, "blocked": True, "code": "archive.jail_violation",
                "text": "",
                "result_for_model": f"BLOCKED [archive.jail_violation] archive escapes jail: {archive!r}"}
    if not archive_resolved.is_file():
        _emit(ctx, "archive_read", {"code": "archive.not_found"})
        return {"ok": False, "blocked": False, "code": "archive.not_found",
                "text": "",
                "result_for_model": f"archive not found: {archive!r} (bundle ships separately)"}
    try:
        if resolved.stat().st_size > _MAX_FILE_BYTES:
            _emit(ctx, "archive_read", {"code": "archive.bad_envelope"})
            return {"ok": False, "blocked": False, "code": "archive.bad_envelope",
                    "text": "", "result_for_model": "archived member oversized"}
        text = resolved.read_text(encoding="utf-8", errors="replace")
    except OSError:
        _emit(ctx, "archive_read", {"code": "archive.not_found"})
        return {"ok": False, "blocked": False, "code": "archive.not_found",
                "text": "", "result_for_model": f"archived member not found: {raw_path!r}"}
    safe = redact_text(text)
    truncated = len(safe) > 8000
    if truncated:
        safe = safe[:8000] + "\n...[truncated]"
    _emit(ctx, "archive_read", {"code": "ok", "truncated": truncated})
    return {"ok": True, "blocked": False, "code": "ok", "text": safe, "truncated": truncated,
            "result_for_model": f"read {raw_path} from {archive} ({len(safe)} chars)"}


def _jail_dir(ctx: Any) -> Path | None:
    """The directory tree the local tools may read.

    ``jail`` wins when set; otherwise the state dir. But a hunt against a
    local project has its source somewhere else entirely — the state dir only
    holds the ledger. With the state dir as the only jail, every absolute
    path into the target is refused as "escapes jail", which is exactly
    backwards: the target is the one place the agent MUST be able to read.

    So ``local_root`` is honoured as a jail too, and a path is accepted when
    it resolves inside ANY of them. The containment rule is unchanged — a
    path outside every root is still refused.
    """
    raw_roots: list[str] = []
    try:
        cfg = getattr(ctx, "config", {}) or {}
        for key in ("jail", "local_root", "state_dir"):
            value = cfg.get(key)
            if value:
                raw_roots.append(str(value))
    except Exception:
        raw_roots = []
    if not raw_roots:
        return None
    resolved: list[Path] = []
    for raw in raw_roots:
        try:
            resolved.append(Path(raw).resolve())
        except OSError:
            continue
    if not resolved:
        return None
    # A single root keeps the old contract (a Path, not a list) for callers
    # that compare against it directly.
    if len(resolved) == 1:
        return resolved[0]
    return _MultiRoot(resolved)


def _emit(ctx: Any, tool: str, extra: dict[str, Any] | None = None) -> None:
    try:
        payload = {"tool": tool}
        if extra:
            payload.update(extra)
        ctx.emit("engine_event", payload)
    except Exception:
        pass


def _norm_seps(value: str) -> str:
    # Catch Windows backtrack on any OS: treat "\" as a separator for jail checks.
    return str(value or "").replace("\\", "/")


def _clamp_hits(raw: Any) -> int:
    try:
        n = int(raw)
    except (TypeError, ValueError):
        return _DEFAULT_MAX_HITS
    return max(1, min(50, n))


def search_files(args: dict[str, Any], ctx: Any) -> dict[str, Any]:
    pattern = str(args.get("pattern", "") or "")
    use_regex = bool(args.get("regex", False))
    max_hits = _clamp_hits(args.get("max_hits", _DEFAULT_MAX_HITS))
    code = "ok"
    ok = True
    blocked = False
    hits: list[dict[str, Any]] = []
    result_for_model = ""

    def _finish() -> dict[str, Any]:
        _emit(ctx, "search_files", {"code": code, "hits": len(hits)})
        if blocked:
            return {
                "ok": False,
                "blocked": True,
                "code": code,
                "hits": [],
                "result_for_model": result_for_model,
            }
        return {
            "ok": ok,
            "blocked": False,
            "code": code,
            "hits": hits,
            "truncated": len(hits) >= max_hits,
            "result_for_model": result_for_model or f"{len(hits)} hit(s)",
        }

    jail = _jail_dir(ctx)
    if jail is None:
        code = "search.jail_violation"
        blocked = True
        ok = False
        result_for_model = f"BLOCKED [{code}] no jail configured"
        return _finish()
    root_raw = str(args.get("root", str(jail)) or str(jail))
    # Normalise Windows separators before resolution so "..\\.." cannot slip through.
    candidate = Path(_norm_seps(root_raw))
    if not candidate.is_absolute():
        candidate = Path(str(jail) + "/" + _norm_seps(root_raw))
    try:
        resolved = candidate.resolve()
    except OSError:
        resolved = None
    # An absolute root is not automatically an escape: read_file accepts an
    # absolute path inside any root, and a search whose root is refused while
    # the file it would find is readable is an inconsistency the agent pays
    # for. Try every root, then fall back to containment against the jail.
    if resolved is None or not _inside_any_root(resolved, jail):
        resolved = _resolve_against_roots(root_raw, jail)
    if resolved is None:
        code = "search.jail_violation"
        blocked = True
        ok = False
        result_for_model = f"BLOCKED [{code}] root is outside the jail"
        return _finish()
    if not pattern:
        code = "search.pattern_required"
        ok = False
        result_for_model = "search requires non-empty 'pattern'"
        return _finish()
    if use_regex and len(pattern) > _MAX_PATTERN_CHARS:
        code = "search.pattern_too_large"
        ok = False
        result_for_model = f"pattern too large (>{_MAX_PATTERN_CHARS} chars)"
        return _finish()
    rx = None
    if use_regex:
        try:
            # Guard ReDoS-shaped input with a wall-clock budget around the whole walk.
            rx = re.compile(pattern)
        except re.error as exc:
            code = "search.regex_invalid"
            ok = False
            result_for_model = f"invalid regex: {exc}"
            return _finish()
    started = time.monotonic()
    budget_s = 5.0
    try:
        search_root = resolved if resolved.is_dir() else resolved.parent
        files = (
            [resolved]
            if resolved.is_file()
            else sorted(p for p in search_root.rglob("*") if p.is_file() and not _is_noise_path(p))
        )
        for path in files:
            if time.monotonic() - started > budget_s:
                code = "search.regex_timeout"
                ok = False
                result_for_model = "search timed out (regex budget exceeded)"
                return _finish()
            try:
                if path.stat().st_size > _MAX_FILE_BYTES:
                    continue
            except OSError:
                continue
            try:
                rel = path.relative_to(jail).as_posix()
            except ValueError:
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            # Keep per-file work bounded.
            if len(text) > 512_000:
                text = text[:512_000]
            for lineno, line in enumerate(text.splitlines(), start=1):
                if len(hits) >= max_hits:
                    break
                if time.monotonic() - started > budget_s:
                    code = "search.regex_timeout"
                    ok = False
                    result_for_model = "search timed out (regex budget exceeded)"
                    return _finish()
                if use_regex:
                    assert rx is not None
                    try:
                        matched = rx.search(line) is not None
                    except re.error:
                        code = "search.regex_invalid"
                        ok = False
                        result_for_model = "invalid regex during search"
                        return _finish()
                else:
                    matched = pattern in line
                if matched:
                    snippet = redact_text(line.strip())[:300]
                    hits.append({"path": rel, "line": lineno, "text": snippet})
            if len(hits) >= max_hits:
                break
    except Exception as exc:
        code = "search.io_error"
        ok = False
        result_for_model = f"search failed: {type(exc).__name__}"
        return _finish()
    result_for_model = f"{len(hits)} hit(s) for {pattern!r}"
    return _finish()


def read_file(args: dict[str, Any], ctx: Any) -> dict[str, Any]:
    raw_path = str(args.get("path", "") or "")
    try:
        offset = max(1, int(args.get("offset", 1)))
    except (TypeError, ValueError):
        offset = 1
    # 200 lines was the default, and a real Solidity file is routinely 500-800.
    # The agent would read the first 200 lines, find no vulnerability, and
    # then re-fetch the SAME file over http_request (which has no line cap)
    # a dozen times to see the rest — one contract audit burned 17 turns
    # re-downloading one file. Default to the whole file; the byte cap below
    # still bounds what actually reaches the model.
    try:
        limit = max(1, min(_MAX_READ_LIMIT, int(args.get("limit", _DEFAULT_READ_LIMIT))))
    except (TypeError, ValueError):
        limit = _DEFAULT_READ_LIMIT
    code = "ok"

    def _blocked(c: str, msg: str) -> dict[str, Any]:
        _emit(ctx, "read_file", {"code": c})
        return {"ok": False, "blocked": True, "code": c, "text": "", "result_for_model": msg}

    jail = _jail_dir(ctx)
    if jail is None:
        return _blocked("scope.outside_jail", "BLOCKED [scope.outside_jail] no jail configured")
    if not raw_path:
        return _blocked("scope.outside_jail", "BLOCKED [scope.outside_jail] path required")
    # Reuse the shared resolver so read_file, archive_read and search_glob
    # agree on what "inside the jail" means. This copy refused every absolute
    # path, which blocked the target project on a local hunt — the agent was
    # told to audit /home/.../contracts and then could not read it.
    _jail_root, resolved, err = _resolve_jailed(ctx, raw_path)
    if not raw_path.startswith(("/", "\\")):
        # A relative path resolves against the FIRST jail root, which is the
        # state dir on a local hunt — but search_glob and search_files report
        # paths relative to the root they FOUND them in, which is local_root.
        # Handing that path straight back resolved to
        # state/contracts/Config.sol, which does not exist, and read_file
        # returned read.not_found: the agent could find a file and then never
        # open it. If the resolved path is not a real file, try every root
        # before giving up.
        #
        # Containment is re-checked on the joined path: joining a root with
        # "../x" escapes that root, and that must stay blocked.
        if resolved is None or not resolved.is_file():
            for root in _jail_roots(ctx):
                try:
                    candidate = (root / raw_path).resolve()
                except (OSError, RuntimeError, ValueError):
                    continue
                if (candidate == root or root in candidate.parents) and candidate.is_file():
                    resolved = candidate
                    err = None
                    break
    if err is not None or resolved is None:
        return _blocked("scope.outside_jail", f"BLOCKED [scope.outside_jail] path escapes jail: {raw_path!r}")
    try:
        size = resolved.stat().st_size
    except OSError as exc:
        _emit(ctx, "read_file", {"code": "read.not_found"})
        return {
            "ok": False,
            "blocked": False,
            "code": "read.not_found",
            "text": "",
            "result_for_model": f"no such file: {raw_path!r} ({exc})",
        }
    truncated = size > _MAX_FILE_BYTES
    try:
        with open(resolved, "rb") as fh:
            raw = fh.read(_MAX_FILE_BYTES + 1)
    except OSError as exc:
        _emit(ctx, "read_file", {"code": "read.io_error"})
        return {
            "ok": False,
            "blocked": False,
            "code": "read.io_error",
            "text": "",
            "result_for_model": f"read failed: {exc}",
        }
    if len(raw) > _MAX_FILE_BYTES:
        raw = raw[:_MAX_FILE_BYTES]
        truncated = True
    text = raw.decode("utf-8", errors="replace")
    lines = text.splitlines()
    # An offset past the end of the file used to slice to an empty string and
    # return ok=True with text "". The agent reads that as "this file is
    # empty" — or, worse, retries the same offset and burns turn after turn on
    # a file it already has. One run recorded 21 read_file calls that all
    # returned {"hits":[],"text":""} for exactly this reason.
    if offset > len(lines) and lines:
        _emit(ctx, "read_file", {"code": "read.offset_past_end"})
        return {
            "ok": False,
            "blocked": False,
            "code": "read.offset_past_end",
            "text": "",
            "result_for_model": (
                f"offset {offset} is past the end of {raw_path!r} "
                f"({len(lines)} line(s)); the whole file is already shown — "
                f"call read_file with no offset to get it from line 1"
            ),
        }
    page = "\n".join(lines[offset - 1 : offset - 1 + limit])
    safe = redact_text(page)
    if len(safe) > _MAX_FILE_BYTES + 256:
        safe = safe[: _MAX_FILE_BYTES + 256]
        truncated = True
    # Tell the model what it did NOT get. A silent cut looks like a complete
    # file, so the agent concludes "nothing here" and moves on — or worse,
    # goes around the tool. Naming the remainder turns the gap into one more
    # read_file call.
    #
    # The instruction must name the LIMIT as well as the offset. An earlier
    # version said only "call read_file with offset=259", and the agent took
    # it literally with limit=1 — reading a 725-line contract one line per
    # turn, 467 turns to finish a file it could have had in one call.
    shown_end = min(offset - 1 + limit, len(lines))
    remaining = len(lines) - shown_end
    more = ""
    if remaining > 0:
        more = (
            f"\n...[file has {len(lines)} lines; showing {offset}-{shown_end}. "
            f"{remaining} more line(s) — call read_file with offset={shown_end + 1} "
            f"and limit={limit} (or omit limit for the default {_DEFAULT_READ_LIMIT})]"
        )
        truncated = True
    _emit(ctx, "read_file", {"code": code, "truncated": truncated})
    marker = "\n...[truncated]" if truncated and not more else ""
    return {
        "ok": True,
        "blocked": False,
        "code": code,
        "text": safe + marker + more if not safe.endswith("[truncated]") else safe,
        "truncated": truncated,
        "result_for_model": (
            f"read {raw_path} ({len(safe)} chars, lines {offset}-{shown_end} of {len(lines)})"
            + (f" — {remaining} more, use offset={shown_end + 1}" if remaining > 0 else "")
        ),
    }


_FRONTMATTER_RE = re.compile(r"^---\s*\n(.*?)\n---\s*\n?(.*)$", re.DOTALL)


def _parse_frontmatter(text: str) -> tuple[dict[str, str], str] | None:
    m = _FRONTMATTER_RE.match(str(text or ""))
    if not m:
        return None
    raw_head, body = m.group(1), m.group(2)
    fields: dict[str, str] = {}
    try:
        import yaml  # noqa: PLC0415

        loaded = yaml.safe_load(raw_head)
        if isinstance(loaded, dict):
            for k, v in loaded.items():
                fields[str(k).strip()] = str(v) if not isinstance(v, str) else v
            return fields, body
    except Exception:
        pass
    for line in raw_head.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        fields[k.strip()] = v.strip()
    return fields, body


def lint_skill_card(text: str, *, is_new: bool, known_tools: set[str] | None = None) -> dict[str, Any]:
    parsed = _parse_frontmatter(text)
    if parsed is None:
        return {"ok": False, "error": "missing frontmatter (--- name/description ---)"}
    fields, body = parsed
    description = str(fields.get("description", "")).strip()
    name = str(fields.get("name", "")).strip()
    if not name or not description:
        return {"ok": False, "error": "frontmatter requires name and description"}
    limit = 60 if is_new else 200
    if len(description) > limit:
        return {
            "ok": False,
            "error": f"description is {len(description)} chars; limit is {limit} (60 for new cards)",
        }
    if is_new:
        linked: list[str] = re.findall(r"`([^`]+)`", body or "")
        if known_tools is not None:
            if not any(item.strip() in known_tools for item in linked):
                return {
                    "ok": False,
                    "error": "body must backtick-link at least one registered tool (e.g. `http_request`)",
                }
        elif not linked:
            return {
                "ok": False,
                "error": "body must backtick-link at least one registered tool (e.g. `http_request`)",
            }
    return {"ok": True, "error": ""}


def register_local_tools(registry: Any) -> Any:
    """Register search_files/read_file on a ToolRegistry (danger=none)."""
    from hunter.agent.tools_base import ToolContext, ToolOutcome  # noqa: PLC0415

    def _wrap(fn):  # type: ignore[no-untyped-def]
        def handler(args: dict[str, Any], ctx: ToolContext) -> ToolOutcome:
            out = fn(args, ctx)
            if out.get("blocked"):
                return ToolOutcome(
                    ok=False,
                    blocked=True,
                    code=str(out.get("code", "blocked")),
                    result_for_model=str(out.get("result_for_model", "blocked")),
                )
            if not out.get("ok"):
                return ToolOutcome(
                    ok=False,
                    code=str(out.get("code", "error")),
                    result_for_model=str(out.get("result_for_model", "error")),
                )
            return ToolOutcome(
                result_for_model=str(out.get("result_for_model", "ok")),
                evidence={
                    "kind": "local_read",
                    "data": {"hits": out.get("hits", []), "text": out.get("text", "")[:4000]},
                },
            )

        return handler

    from hunter.agent.tools_base import ToolSpec  # noqa: PLC0415

    for spec_dict, fn in (
        (SEARCH_FILES_SPEC, search_files),
        (READ_FILE_SPEC, read_file),
        (SEARCH_GLOB_SPEC, search_glob),
        (ARCHIVE_READ_SPEC, archive_read),
    ):
        registry.register(
            ToolSpec(
                name=str(spec_dict["name"]),
                description=str(spec_dict["description"]),
                parameters=dict(spec_dict["parameters"]),
                handler=_wrap(fn),
                danger="none",
            )
        )
    return registry
