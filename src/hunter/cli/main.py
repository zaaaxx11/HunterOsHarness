"""`hunter` — the HunterOs Harness CLI.

Every command reads/writes through the ledger; reports render only from
ledger rows; the claim gate cannot be bypassed from here (enforced below it).

State directory: ``--state`` option, env ``HUNTER_STATE_DIR``, or ``~/.hunter``
(the unified home) (in that order of precedence per invocation).

Error doctrine: per-command handlers cover the classified paths; everything
that still escapes is rendered by :mod:`hunter.cli.handle` — one line plus a
``where:`` location, never a surprise traceback.
"""

from __future__ import annotations

import os
import sqlite3
import sys
from pathlib import Path
from typing import Annotated, Any, cast
from urllib.parse import urlparse

import typer
import yaml
from rich.markdown import Markdown as RichMarkdown
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from hunter.cli.handle import handle_cli_error, is_verbose, set_verbose
from hunter.cli.hunt_close import HUNT_CLOSE_VERBS
from hunter.kernel.findings import SEVERITY_ORDER
from hunter.kernel.ledger import Ledger
from hunter.palette import PALETTE, make_console
from hunter.tools.scope import (
    LOCAL_HOSTS,
    ScopeSet,
    ScopeViolation,
    localhost_scope,
    scope_from_manifest,
)

app = typer.Typer(
    help="HunterOs Harness — evidence-first security-audit harness.",
    rich_markup_mode="rich",
    context_settings={"help_option_names": ["-h", "--help"]},
)
console = make_console()
err_console = make_console(stderr=True)


def _version() -> str:
    # Source version is authoritative in editable/dev checkouts; stale wheel
    # metadata must not make the CLI announce an older release.
    from hunter import __version__

    return __version__


# ------------------------------------------------------------- root callback --

@app.callback(invoke_without_command=True)
def _root_callback(
    ctx: typer.Context,
    verbose: bool = typer.Option(
        False,
        "--verbose",
        help="Print full tracebacks for unexpected errors (or set HUNTEROS_VERBOSE=1).",
    ),
    version_flag: bool = typer.Option(
        False,
        "--version",
        is_eager=True,
        help="Print the version and exit without touching user state.",
    ),
) -> None:
    """Global options. Run `hunter` with no subcommand for the welcome panel."""
    set_verbose(verbose)
    if version_flag:
        typer.echo(f"hunter {_version()}")
        raise typer.Exit(0)
    # M11 one home: resolve ~/.hunter and run the copy-once legacy migration
    # (originals in ~/.hunteros are NEVER deleted) BEFORE anything loads the
    # unified home. The pinned notice prints once per process — only when THIS
    # command actually migrated something (the notes diff), so later commands
    # in the same process stay quiet. Migration MUST run before load_keys_env:
    # keys-path resolution itself can migrate (RuntimePaths.resolve defaults to
    # migrate=True), which would otherwise fire before the notes baseline and
    # silently suppress the notice.
    from hunter.home import MIGRATION_NOTICE, ensure_home, migration_notes

    notes_before = migration_notes()
    ensure_home()
    if migration_notes() != notes_before:
        # Migration is diagnostics, not command data. Keep JSON stdout
        # byte-pure while still showing the notice in normal CLI output.
        typer.echo(MIGRATION_NOTICE, err=True)

    # keys.env (written by `hunter init` / `hunter config key set` when a key
    # is pasted) is loaded into the environment with setdefault semantics at
    # every startup — real env vars win. load_keys_env cannot raise
    # (best-effort by contract).
    from hunter.llm.keys import load_keys_env

    load_keys_env()

    # M4: polite background version check — one daemon thread per process,
    # never for `hunter update` (it checks forcefully itself) and never for
    # the long-lived surfaces; the notice prints AFTER command output via a
    # context-close hook (click closes the root context last, even when a
    # subcommand raises Exit).
    from hunter.cli import update_core

    sub = ctx.invoked_subcommand
    if sub != "update":  # the update command performs its own forced check
        update_core.start_background_check(suppress_notice=sub in update_core.QUIET_COMMANDS)
    ctx.call_on_close(update_core.emit_notice)  # pop is empty when nothing spawned
    if ctx.invoked_subcommand is None:
        # Bare `hunter` → interactive TUI when a brain is already configured;
        # first-run (no config) → welcome panel + onboarding wizard.
        from hunter.cli.init_wizard import config_missing, offer_onboarding

        missing = config_missing(env=os.environ, home=None)
        if missing:
            from hunter._data.branding import welcome_lines

            body = Text("\n".join(welcome_lines(_version())))
            console.print(
                Panel(body, title="hunter", border_style=PALETTE["base"], subtitle="Evidence or Nothing")
            )
            offer_onboarding(console=console)
        else:
            from hunter.tui.app import run as run_tui

            run_tui()


def _open_ledger(state: Path | None) -> Ledger:
    # `state` is a state DIRECTORY (pipeline convention); the db lives inside it.
    if state is None:
        return Ledger()
    from hunter.runtime_paths import RuntimePaths

    return Ledger(RuntimePaths.resolve(state=state, migrate=False).ledger)


def _ledger_guard(exc: Exception) -> typer.Exit:
    """A corrupt/unreadable ledger is a diagnosis, not a traceback."""
    err_console.print(f"[hunter.error]ledger error:[/hunter.error] {type(exc).__name__}: {exc}")
    return typer.Exit(1)


@app.command()
def triage(
    run_id: str | None = typer.Argument(None, help="Run id, or 'all' to triage every finding in the ledger (default: latest run)."),
    state: Path | None = typer.Option(None, "--state", help="State directory."),
    in_scope: str | None = typer.Option(
        None, "--in-scope", help="Comma-separated in-scope hosts (e.g. btcgpu.org,btgofficial.org)."
    ),
    min_verdict: str = typer.Option(
        "NEEDS FIXES", "--min", help="Only print findings at or above this verdict (READY|NEEDS FIXES|DO NOT SUBMIT)."
    ),
) -> None:
    """Triage findings against bug-bounty report discipline (claude-kit rules).

    Returns a per-finding verdict (READY / NEEDS FIXES / DO NOT SUBMIT) backed by
    cited checks. A finding is never marked READY on model opinion alone — it needs
    a replayable PoC and an in-scope target. Out-of-scope or excluded-class findings
    are DO NOT SUBMIT.
    """
    from hunter.verify import triage_finding
    from hunter.verify.l5_bugbounty import TriageResult

    ledger = _open_ledger(state)
    try:
        want_all = (run_id or "").lower() == "all"
        if want_all:
            findings = ledger.findings()
            rid = "all runs"
        else:
            rid = run_id or _latest_run_id(ledger)
            findings = ledger.findings(rid)

        if not findings:
            err_console.print(f"[hunter.error]No findings in run {rid}.[/hunter.error]")
            raise typer.Exit(1)

        scope_list = [s.strip().lower() for s in (in_scope or "").split(",") if s.strip()]

        rank = {"READY": 0, "NEEDS FIXES": 1, "DO NOT SUBMIT": 2}
        want = rank.get(min_verdict.upper(), 1)

        ready = passed = 0
        for f in findings:
            claim = {
                "id": f.id,
                "target": f.endpoint or (f.key or ""),
                "title": f.title,
                "description": f.description,
                "impact": f.impact,
                "payload_used": f.payload_used,
                "poc": (f.poc_path or ""),
                "evidence": f.payload_used or "",
                "cwe": f.cwe,
            }
            # pull the PoC file contents if referenced
            if f.poc_path and Path(f.poc_path).is_file():
                try:
                    claim["poc"] = Path(f.poc_path).read_text(encoding="utf-8", errors="replace")
                except Exception:  # noqa: BLE001
                    pass
            res: TriageResult = triage_finding(claim, in_scope=scope_list)
            if rank.get(res.verdict, 1) >= want:
                console.print(f"\n[bold]{f.title or f.id}[/bold]  [{res.verdict}]({f.id})")
                if res.checks:
                    for c in res.checks:
                        tag = {"critical": "red", "major": "yellow", "strong": "yellow", "minor": "cyan"}.get(c.severity, "white")
                        console.print(f"  [{tag}]{c.severity.upper()} · {c.category}[/{tag}]: {c.quote}")
                        console.print(f"    → fix: {c.fix}")
                if res.good:
                    for g in res.good:
                        console.print(f"  [green]✓[/green] {g}")
            if res.verdict == "READY":
                ready += 1
            passed += 1

        console.print(f"\n[bold]Triage of {passed} findings:[/bold] {ready} READY, "
                      f"{passed - ready} below '{min_verdict}'.")
    finally:
        ledger.close()


@app.command()
def deepdive(
    run_id: str | None = typer.Argument(None, help="Run id, or 'all' to deep-dive every finding in the ledger (default: latest run)."),
    state: Path | None = typer.Option(None, "--state", help="State directory."),
) -> None:
    """Re-issue a live probe for each finding and prove/disprove it on the wire.

    A finding is EXPLOITABLE only if a fresh request to the real target shows the
    bug; NOT EXPLOITABLE if the response disproves it; UNVERIFIABLE if there is no
    testable surface. This is the enforcement half of the report discipline: no
    live proof, no claim.
    """
    from hunter.verify import deep_dive_all, DeepDiveResult

    ledger = _open_ledger(state)
    try:
        want_all = (run_id or "").lower() == "all"
        findings = ledger.findings() if want_all else ledger.findings(run_id or _latest_run_id(ledger))
        if not findings:
            err_console.print("[hunter.error]No findings to deep-dive.[/hunter.error]")
            raise typer.Exit(1)

        exploitable = unverifiable = 0
        for r in deep_dive_all(findings):
            if r.verdict == "EXPLOITABLE":
                exploitable += 1
                tag = "red"
            elif r.verdict == "UNVERIFIABLE":
                unverifiable += 1
                tag = "cyan"
            else:
                tag = "green"
            console.print(f"\n[bold]{r.finding_id} · {r.title}[/bold]  [{tag}]{r.verdict}[/{tag}]")
            console.print(f"  class: {r.klass}")
            if r.request:
                console.print(f"  req: {r.request}")
            console.print(f"  → {r.reason}")
            if r.response_excerpt:
                console.print(f"  resp: {r.response_excerpt[:200]}")

        console.print(f"\n[bold]Deep-dive:[/bold] {exploitable} EXPLOITABLE, "
                      f"{len(findings) - exploitable - unverifiable} NOT EXPLOITABLE, "
                      f"{unverifiable} UNVERIFIABLE.")
    finally:
        ledger.close()


def _latest_run_id(ledger: Ledger) -> str:
    runs = ledger.runs()
    if not runs:
        err_console.print("[hunter.error]No runs in the ledger yet — run `hunter demo` or `hunter scan` first.[/hunter.error]")
        raise typer.Exit(1)
    return str(runs[-1]["run_id"])


def _local_root_for_target(target: str, config: dict[str, Any] | None = None) -> Path | None:
    """The local directory a hunt target is mounted from, if any.

    ``mount_local_dir`` serves a directory over loopback, so by the time the
    scope is built the original path is only visible in the run config.
    Recover it from there, and return ``None`` for a plain localhost URL
    (a demo target with no project behind it).
    """
    candidates: list[str] = []
    if isinstance(config, dict):
        raw = config.get("local_root")
        if raw:
            candidates.append(str(raw))
    env_root = os.environ.get("HUNTER_LOCAL_ROOT")
    if env_root:
        candidates.append(env_root)
    for candidate in candidates:
        try:
            resolved = Path(candidate).expanduser().resolve()
        except (OSError, RuntimeError, ValueError):
            continue
        if resolved.is_dir():
            return resolved
    return None


def _scope_for_target(target: str, scope_file: Path | None) -> ScopeSet:
    """localhost targets are always allowed; anything else needs a manifest."""
    try:
        host = (urlparse(target).hostname or "").lower()
    except ValueError:  # malformed IPv6 literal etc. — fail closed, exit 2
        err_console.print(f"[hunter.error]BLOCKED:[/hunter.error] target {target!r} is not a valid URL.")
        raise typer.Exit(2) from None
    if host in LOCAL_HOSTS:
        # stderr on purpose: with --json this line must never touch stdout.
        if scope_file is not None:
            err_console.print("[dim]note: target is localhost; scope manifest ignored[/dim]")
        # A local-directory hunt is mounted on loopback, so the URL says
        # nothing about where the code lives. Carry the directory through as
        # a local root: without it the scope has no local_roots, and every
        # contract tool (forge_build, slither_run, cast_call) refuses the
        # project it was pointed at as "out of scope".
        local_root = _local_root_for_target(target)
        if local_root is not None:
            return ScopeSet(
                frozenset(),
                name=f"local:{local_root.name}",
                local_roots=(str(local_root),),
            )
        return localhost_scope()
    if scope_file is None:
        err_console.print(
            f"[hunter.error]BLOCKED:[/hunter.error] target '{host}' is not localhost. "
            "Pass [bold]--scope scope.json[/bold] with an authorized scope manifest "
            '(e.g. {"name": "client-x", "hosts": ["example.com"]}).'
        )
        raise typer.Exit(2)
    try:
        return scope_from_manifest(scope_file)
    except ValueError as exc:  # invalid/empty manifest — usage error, exit 2
        err_console.print(f"[hunter.error]BLOCKED:[/hunter.error] invalid scope manifest: {exc}")
        raise typer.Exit(2) from exc


_SEV_COLOR = {"critical": "red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim"}


def _sev_markup(severity) -> str:
    value = severity.value
    return f"[{_SEV_COLOR.get(value, 'white')}]{value}[/{_SEV_COLOR.get(value, 'white')}]"


# ------------------------------------------------------------------ version ---

@app.command()
def version() -> None:
    """Print the harness version."""
    console.print(f"hunter {_version()}")


@app.command("pause")
def pause(
    state: Path | None = typer.Option(None, "--state", help="State directory."),
) -> None:
    """Pause new daemon work without killing an in-flight hunt."""
    from hunter._daemon_shim import daemon_running, pause_flag_path
    from hunter.home import state_dir
    from hunter.hospitality import paused_message

    resolved = state_dir(state)
    running, _pid = daemon_running(resolved)
    if not running:
        typer.echo("engine is off — nothing to pause")
        raise typer.Exit(1)
    pause_flag_path(resolved).parent.mkdir(parents=True, exist_ok=True)
    pause_flag_path(resolved).write_text("", encoding="utf-8")
    typer.echo(paused_message())


@app.command("resume")
def resume(
    state: Path | None = typer.Option(None, "--state", help="State directory."),
) -> None:
    """Resume queued daemon work and clear a stale pause flag."""
    from hunter._daemon_shim import daemon_running, pause_flag_path, queue_dir
    from hunter.home import state_dir
    from hunter.hospitality import resume_message

    resolved = state_dir(state)
    flag = pause_flag_path(resolved)
    running, _pid = daemon_running(resolved)
    flag.unlink(missing_ok=True)
    if not running:
        typer.echo("engine was off — pause flag cleared")
        return
    pending = len(list(queue_dir(resolved).glob("task-*.json"))) if queue_dir(resolved).exists() else 0
    typer.echo(resume_message(pending))


# --------------------------------------------------------------------- hunt ---

@app.command()
def hunt(
    targets: list[str] = typer.Argument(None, help="URL, host[:port], repo, local directory, or a free-form description."),
    scope: Path | None = typer.Option(None, "--scope", help="Scope manifest JSON."),
    engine: str | None = typer.Option(None, "--engine", help="deterministic | mock | llm."),
    state: Path | None = typer.Option(None, "--state", help="State directory."),
    json_out: bool = typer.Option(False, "--json", help="Machine-readable JSON."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Assume yes for proposed scope."),
    daemon_target: str | None = typer.Option(
        None, "--target", help="Daemon verb: hunt target for `hunt start`."
    ),
    budget_opt: str | None = typer.Option(
        None, "--budget", help="Daemon verb: maximum hunt budget in USD (0 is unlimited)."
    ),
    time_opt: str | None = typer.Option(
        None, "--time", help="Max wall time in seconds (3600=1h, 0=unlimited; prompts when omitted)."
    ),
    min_time_opt: str | None = typer.Option(
        None, "--min-time", help="Daemon verb: minimum wall time floor (ignored for plain hunts)."
    ),
    force: bool = typer.Option(
        False, "--force", help="Daemon verb: force start/stop (ignored for plain hunts)."
    ),
    lines: int | None = typer.Option(
        None, "--lines", help="Daemon verb: line count for `hunt logs` (ignored for plain hunts)."
    ),
    close_outcome: str | None = typer.Option(
        None, "--outcome", help="close verb: proven | partial | blocked | abandoned (ignored for plain hunts)."
    ),
    session_id: str | None = typer.Option(
        None, "--session", help="Session id for this hunt (one daemon per session)."
    ),
    resume: str | None = typer.Option(
        None, "--resume", help="Resume a closed session by id instead of starting a new one."
    ),
) -> None:
    """One-command hunt with Strix exit codes: 0 clean, 1 error, 2 findings, 3 refused.

    Daemon verbs ride the same command: `hunt start --target URL --time 2h`,
    `hunt stop`, `hunt status [--json]`, `hunt restart`, `hunt logs --lines N`.
    Run lifecycle: `hunt close <run_id> [--outcome ...] [--json]`.
    """
    # F2 verb interception: click turns `hunt start --target URL` into THIS
    # command (the verb becomes the positional target) — delegate before the
    # plain-hunt path can touch it. A plain `hunter hunt <URL>` is never
    # misrouted: normalize_hunt_target rejects those tokens as targets.
    if targets and targets[0] in {"start", "stop", "status", "restart", "logs"}:
        target = targets[0]
        from hunter._daemon_shim import dispatch_hunt_alias

        raise typer.Exit(
            dispatch_hunt_alias(
                target,
                target=daemon_target,
                scope=scope,
                engine=engine,
                state=state,
                json_out=json_out,
                yes=yes,
                time_text=time_opt,
                min_time_text=min_time_opt,
                budget_text=budget_opt,
                force=force,
                lines=lines,
            )
        )
    # RETENTION-SPEC A verb interception: `hunt close <run_id>` arrives here
    # with "close" as the positional target. Delegate to cli/hunt_close.py
    # before the free-form/target normalization path can treat it as a hunt.
    if targets and targets[0] in HUNT_CLOSE_VERBS:
        from hunter.cli.hunt_close import dispatch_hunt_close

        rest = list(targets[1:])
        if not rest:
            err_console.print(
                "[hunter.error]BLOCKED:[/hunter.error] `hunt close` needs a run id "
                "(see `hunter runs`)."
            )
            raise typer.Exit(2)
        raise typer.Exit(
            dispatch_hunt_close(
                rest[0],
                outcome=close_outcome,
                state=state,
                json_out=json_out,
            )
        )
    # Interactive mode: no positional targets → ask the operator what to hunt.
    # Unless --target was explicitly set (the daemon flag) — use it directly.
    if not targets and daemon_target:
        targets = [daemon_target]
    elif not targets:
        console.print("[bold]HunterOs — What do you want to hunt?[/bold]")
        raw = typer.prompt("Target (URL, dir, repo, or description)")
        if not raw or not raw.strip():
            err_console.print("[hunter.error]BLOCKED:[/hunter.error] no target provided.")
            raise typer.Exit(3)
        targets = [raw.strip()]
    # Interactive mode: no --time → ask the operator.
    # When --time was explicitly set to "0" (unlimited), skip the prompt.
    # The prompt is also skipped in --json mode and when stdin is NOT a tty:
    # a non-tty caller (pipe, CI, a chat command, a scripted test) cannot
    # answer it, so the command must fall back to the default instead of
    # blocking on a read that will never come.
    if not time_opt and daemon_target is None and (json_out or not _stdin_isatty()):
        time_opt = "21600"
    elif not time_opt and daemon_target is None:
        from hunter.cli.menu import interactive_menu

        presets = [
            ("30s", "quick test"),
            ("1800", "30 min"),
            ("10800", "3 hours (recommended)"),
            ("21600", "6 hours"),
            ("86400", "24 hours"),
        ]
        labels = [f"{label} — {desc}" for label, desc in presets]
        chosen = interactive_menu(
            console, labels, prompt_text="Time budget:", default_index=2,
            footer_text="↑↓ navigate · Enter select · Esc back",
        )
        time_opt = chosen.split(" — ")[0] if chosen else "10800"
    # Free-form description: if the single argument is not a URL/dir, ask the
    # LLM to extract concrete targets from it.
    if len(targets or []) == 1:
        from hunter.hunt import normalize_hunt_target as _nht

        _norm, _kind = _nht(targets[0])
        if _kind == "invalid" or " " in targets[0].strip():
            # Resolve the mandate as a WHOLE first. `extract_targets` splits a
            # mandate into fragments, which throws away the chain-id / RPC
            # context that rides alongside a bare address — "audit 0x… on chain
            # 537713 via https://…" must not become the context-free "0x…".
            from hunter.workflow.target_resolve import (
                resolve_hunt_target as _rht0,
            )

            _provider = None
            try:
                from hunter.llm.config import find_config_path as _fcp
                from hunter.llm.config import load_config as _lc
                from hunter.llm.router import provider_from_config as _pfc

                _cfg_path = _fcp()
                if _cfg_path is not None and _cfg_path.is_file():
                    _provider = _pfc(_lc(_cfg_path))
            except Exception:
                _provider = None

            _whole = _rht0(
                targets[0], normalize_hunt_target=_nht, provider=_provider
            )
            if _whole.ok:
                # A single resolved target (URL, RPC, or local dir) — keep the
                # mandate whole and let the normal path below handle it.
                targets = [_whole.target]
                # Carry the LLM-proposed scope across: the plain-hunt path
                # below only knows about `--scope`, so materialise the manifest
                # into the state dir and point the flag at it. An explicit
                # --scope from the operator still wins (it is checked first).
                if _whole.scope_manifest is not None and scope is None:
                    try:
                        import json as _json0

                        from hunter.home import state_dir as _sd0

                        _d0 = _sd0(state)
                        _d0.mkdir(parents=True, exist_ok=True)
                        _mp0 = _d0 / "llm-proposed-scope.json"
                        _mp0.write_text(
                            _json0.dumps(_whole.scope_manifest, indent=2),
                            encoding="utf-8",
                        )
                        scope = _mp0
                    except OSError:
                        pass
            else:
                from hunter.workflow.scope_recognize import extract_targets as _et

                targets = _et(_provider, targets[0]) or []
            if not targets:
                err_console.print("[hunter.error]BLOCKED:[/hunter.error] no hunt target found in description")
                raise typer.Exit(3)

    # Agent mode: hunts run in-process via run_targets(). The daemon BFS
    # scheduler was removed — there is no daemon to check or start, so the
    # old "is the daemon running / boot the daemon" guard here was dead
    # code (start_daemon is a stub that always returned 0). run_targets()
    # below executes each target directly in this process.
    if len(targets or []) >= 1:
        from hunter.duration import parse_duration
        from hunter.home import state_dir as _state_dir
        from hunter.tools.scope import scope_from_manifest
        from hunter.workflow.scope_recognize import recognize_scope

        # ``state_dir`` always returns a resolved ``Path`` (explicit -> env ->
        # ``~/.hunter``); the ``str | None`` in its signature only describes
        # the *explicit* argument.
        resolved_state: Path = _state_dir(state)
        # The operator's explicit --scope manifest is authoritative. It is
        # resolved HERE, before any recognition, because `recognize_scope`
        # asks the LLM to guess a scope from the target string — and a guess
        # must never replace an approved manifest.
        manifest_scope = None
        if scope is not None:
            try:
                manifest_scope = scope_from_manifest(scope)
            except (ValueError, OSError) as exc:
                err_console.print(
                    f"[hunter.error]BLOCKED:[/hunter.error] invalid scope manifest: {exc}")
                raise typer.Exit(3) from exc
        provider = None
        # RAG-mode engine name. ``engine or (...)`` never yields None, so this
        # narrow is real (not a silenced Optional); the plain-hunt path below
        # keeps its own Optional probe semantics.
        rag_engine: str = engine or "deterministic"
        if (engine or "llm") == "llm":
            try:
                from hunter.llm.config import find_config_path, load_config
                from hunter.llm.router import provider_from_config

                config_path = find_config_path()
                if config_path is not None and config_path.is_file():
                    provider = provider_from_config(load_config(config_path))
            except Exception:
                provider = None
        # Declared ``str | None`` (not the concrete value): the plain-hunt path
        # below re-binds it from the optional ``--engine`` flag and treats
        # ``None`` as "probe for a provider", so this binding must keep that
        # possibility visible to the type checker.
        selected_engine: str | None = engine or ("llm" if provider is not None else "deterministic")
        # `--time 0` is the documented spelling for "no wall clock cap" (the
        # config default when wall_seconds is unset); a non-positive parse of
        # an EXPLICIT --time is therefore unlimited, not the 6h fallback.
        # Only a MISSING --time falls back to 6h.
        if time_opt is None:
            budget_s = 21600
        else:
            try:
                budget_s = parse_duration(time_opt)
            except Exception:
                budget_s = 21600
        first_scope = None
        # The RAG queue validates each task's target with
        # `normalize_hunt_target`, which rejects a bare contract address. So
        # resolve every extracted target here first — a contract address is
        # replaced with its RPC URL, and a local dir is passed through.
        import json as _json_for_rag

        from hunter.hunt import normalize_hunt_target as _nht_for_rag
        from hunter.workflow.target_resolve import resolve_hunt_target as _rht
        for tgt in targets or []:
            _resolved = _rht(
                tgt,
                normalize_hunt_target=_nht_for_rag,
                provider=provider,
                logger=None if json_out else (lambda m: console.print(f"[hunter.note]{m}[/hunter.note]")),
            )
            if not _resolved.ok:
                err_console.print(f"[hunter.error]BLOCKED:[/hunter.error] {_resolved.reason}")
                raise typer.Exit(3)
            tgt = _resolved.target
            # An explicit --scope manifest WINS. When absent, try auto-detection:
            # 1. If target itself is a JSON file → treat it as a scope manifest
            # 2. Otherwise, use the LLM-proposed scope from target_resolve
            tgt_scope = manifest_scope
            if tgt_scope is None:
                from hunter.tools.scope import ScopeSet as _SS
                tgt_path = Path(tgt).expanduser()
                if tgt_path.is_file() and tgt_path.suffix == ".json":
                    try:
                        tgt_scope = scope_from_manifest(tgt_path)
                        # scope file expands the target list to its hosts
                        scope_hosts = list(tgt_scope.allowed_hosts)
                        if scope_hosts:
                            targets = scope_hosts  # REPLACE: scope = all hosts
                        first_scope = tgt_scope
                        break  # scope file replaces all targets
                    except (ValueError, OSError) as exc:
                        err_console.print(f"[hunter.error]BLOCKED:[/hunter.error] invalid scope: {exc}")
                        raise typer.Exit(3) from exc
                elif tgt_path.is_dir():
                    _auto_name = f"auto-{tgt_path.name}"
                    tgt_scope = _SS(
                        allowed_hosts=frozenset(),
                        name=_auto_name,
                        local_roots=(str(tgt_path.resolve()),),
                    )
                    # DON'T overwrite targets — local dir = one target, keep list intact
            if tgt_scope is None and _resolved.scope_manifest is not None:
                try:
                    from hunter.home import state_dir as _sd_fn

                    _sd = _sd_fn(resolved_state)
                    _sd.mkdir(parents=True, exist_ok=True)
                    _mp = _sd / "llm-proposed-scope.json"
                    _mp.write_text(_json_for_rag.dumps(_resolved.scope_manifest, indent=2), encoding="utf-8")
                    tgt_scope = scope_from_manifest(_mp)
                except (ValueError, OSError) as exc:
                    err_console.print(f"[hunter.error]BLOCKED:[/hunter.error] {exc}")
                    raise typer.Exit(3) from exc
            if tgt_scope is None:
                tgt_scope = recognize_scope(provider, tgt)
            if first_scope is None:
                first_scope = tgt_scope
            # Multi-target is handled by the RAG seed loop which walks
            # every host in the approved scope — individual enqueue
            # calls to the daemon stub are unnecessary and were silently
            # dropping targets since the daemon was removed.
        if first_scope is None:
            # No target produced a scope (empty target list). Refuse rather
            # than hand RagConfig a None it will choke on later.
            err_console.print(
                "[hunter.error]BLOCKED:[/hunter.error] no scope resolved for any target")
            raise typer.Exit(3)
        # Multi-target: fan out over a bounded pool while every LLM dial stays
        # behind the process-wide rate limiter. Shared state is lock-guarded.
        from hunter.workflow.multi_target import TargetSpec, run_targets

        target_specs: list[TargetSpec] = []
        for tgt_idx, tgt in enumerate(targets or []):
            # A --scope manifest is authoritative for EVERY target, including
            # multi-target runs. This loop used to reset tgt_scope to None for
            # len(targets) > 1 and fall back to recognize_scope() — an LLM
            # guess per target that silently dropped allow_subdomains and
            # exclude_hosts from the approved manifest (run R-78795bd6a350
            # recorded scope {"allow_subdomains": false} for an operator
            # manifest that says true) and could invent hosts nobody
            # authorized. Recognition is the fallback ONLY when the operator
            # gave no manifest at all.
            tgt_scope = manifest_scope
            if tgt_scope is None:
                from hunter.tools.scope import ScopeSet as _ScopeSet

                tgt_path = Path(tgt).expanduser()
                if tgt_path.is_dir():
                    tgt_scope = _ScopeSet(
                        allowed_hosts=frozenset(),
                        name=f"auto-target-{tgt_idx}",
                        local_roots=(str(tgt_path.resolve()),),
                    )
                else:
                    tgt_scope = recognize_scope(provider, tgt)
            else:
                # The manifest owns the network allowlist. A local DIRECTORY
                # target still needs its own path as a local root: the file /
                # forge / slither tools gate allows_local_root(), so a manifest
                # with no local_roots would refuse the very directory the
                # operator named (it used to get an auto scope instead). This
                # is additive and fail-closed: the host allowlist, subdomain
                # flag and exclusions are untouched, and the root is only
                # added when the manifest declares none.
                tgt_path = Path(tgt).expanduser()
                if not tgt_scope.local_roots and tgt_path.is_dir():
                    from dataclasses import replace as _dc_replace

                    tgt_scope = _dc_replace(
                        tgt_scope,
                        name=f"{tgt_scope.name}+local:{tgt_path.name}",
                        local_roots=(str(tgt_path.resolve()),),
                    )
            if tgt_scope is None:
                if not json_out:
                    err_console.print(f"[hunter.error]BLOCKED:[/hunter.error] no scope for {tgt}")
                target_specs.append(TargetSpec(tgt, None))  # counted as failed below
                continue

            prefix = ""
            if not json_out and len(targets or []) > 1:
                host = urlparse(tgt).hostname if "://" in tgt else None
                shown = f" (host: {host})" if host else ""
                prefix = f"[{tgt_idx+1}/{len(targets)}] target: {tgt}{shown}"
            target_specs.append(TargetSpec(tgt, tgt_scope, prefix))

        # A spec with a None scope is an upstream resolution failure — don't
        # hand it to the runner.
        unresolved = [s for s in target_specs if s.scope is None]
        runnable = [s for s in target_specs if s.scope is not None]

        total_ok, runner_failed, errors = run_targets(
            runnable,
            state_dir=resolved_state,
            engine=rag_engine,
            time_budget_s=float(budget_s),
            provider=provider,
            max_workers=3,
            parallel=not bool(os.environ.get("HUNTEROS_SEQUENTIAL_TARGETS")),
            log=(lambda msg: typer.echo(msg)) if not json_out else None,
        )
        total_failed = runner_failed + len(unresolved)
        for error in errors:
            if not json_out:
                err_console.print(f"[hunter.error] {error}")

        if not json_out:
            typer.echo(f"[hunter] multi-target done: {total_ok} ok, {total_failed} failed")
        if json_out:
            import json as _json
            console.print_json(_json.dumps({
                "status": "completed",
                "targets": {"ok": total_ok, "failed": total_failed},
                "verified": 0,
                "findings": [],
                "stats": {"multi_target": True},
            }))
        raise typer.Exit(0 if total_ok >= total_failed else 1)

    import json

    from hunter.hunt import (
        confirm_prompt,
        mount_local_dir,
        normalize_hunt_target,
        propose_manifest,
        run_hunt,
    )
    from hunter.tools.scope import ScopeSet, scope_from_manifest

    target = (targets[0] if targets else "")
    # Free-form mandate parsing. The deterministic gate still decides first
    # (a URL, host, or existing directory goes straight through), but when it
    # refuses, the LLM gets a turn before the run is blocked. This is what lets
    # `hunter hunt "audit the relay chain contracts on 537713"` work at all.
    from hunter.workflow.target_resolve import resolve_hunt_target

    chosen_scope = None
    _provider_for_parse = None
    _normalized, _kind = normalize_hunt_target(target)
    if _kind == "invalid":
        # Only build a provider when the gate actually refused: a plain URL
        # target must not fire the LLM-config seam at all (a test counts these).
        try:
            from hunter.llm.config import find_config_path as _fcp0
            from hunter.llm.config import load_config as _lc0
            from hunter.llm.router import provider_from_config as _pfc0

            _cfg0 = _fcp0()
            if _cfg0 is not None and _cfg0.is_file():
                _provider_for_parse = _pfc0(_lc0(_cfg0))
        except Exception:
            _provider_for_parse = None

    resolved = resolve_hunt_target(
        target,
        normalize_hunt_target=normalize_hunt_target,
        provider=_provider_for_parse,
        logger=None if json_out else (lambda msg: console.print(f"[hunter.note]{msg}[/hunter.note]")),
    )
    if not resolved.ok:
        err_console.print(
            f"[hunter.error]BLOCKED:[/hunter.error] {resolved.reason or 'invalid hunt target'}"
        )
        raise typer.Exit(3)
    normalized = resolved.target
    kind = resolved.kind
    if resolved.via_llm and not json_out:
        typer.echo(f"target parsed by LLM -> {kind}: {normalized}")
    # An operator-supplied --scope manifest is authoritative; the LLM-proposed
    # manifest is only used when the operator gave none.
    if resolved.scope_manifest is not None and scope is None and kind != "dir":
        # `scope_from_manifest` reads a JSON file, so materialise the
        # LLM-proposed manifest into the state directory first. This keeps one
        # parsing path instead of a second, divergent in-memory one.
        try:
            from hunter.home import state_dir as _state_dir_fn

            _st = _state_dir_fn(state)
            _st.mkdir(parents=True, exist_ok=True)
            _manifest_path = _st / "llm-proposed-scope.json"
            _manifest_path.write_text(
                json.dumps(resolved.scope_manifest, indent=2), encoding="utf-8"
            )
            chosen_scope = scope_from_manifest(_manifest_path)
        except (ValueError, OSError) as exc:
            err_console.print(
                f"[hunter.error]BLOCKED:[/hunter.error] invalid LLM-proposed scope: {exc}"
            )
            raise typer.Exit(3) from exc
        if not json_out:
            typer.echo(
                f"LLM-proposed scope: {len(resolved.scope_manifest.get('hosts') or [])} host(s), "
                f"{len(resolved.scope_manifest.get('local_roots') or [])} local root(s)"
            )
    # Re-binds from the optional --engine flag, then defaults. After this point
    # the value is always a concrete engine string, so the narrow is real and
    # not a silenced Optional.
    selected_engine = engine
    if selected_engine is not None and selected_engine not in {
        "deterministic", "evm", "mock", "llm", "review"
    }:
        err_console.print(
            "[hunter.error]BLOCKED:[/hunter.error] unknown engine; "
            "engines: deterministic, evm, mock, llm, review"
        )
        raise typer.Exit(3)
    # NOTE: no reset here — `chosen_scope` may already hold the LLM-proposed
    # scope from the target-resolution pass above, and resetting it would
    # silently discard it. `kind == "dir"` re-binds it below regardless.
    #
    # Session lifecycle (daemon) only applies to URL/network targets. For a
    # local directory the source-audit branch runs inline and exits on its own,
    # so skip the (currently-unavailable) session wiring there.
    if kind != "dir":
        from hunter.session import (
            SessionExists,
            SessionNotFound,
            close_session,
            create_session,
            open_session,
            resume_session,
        )

    active_session = None
    if resume:
        try:
            active_session = resume_session(resume, state_dir=state)
            if not json_out:
                typer.echo(f"session {resume} resumed — target {active_session.target}")
        except SessionNotFound as exc:
            err_console.print(f"[hunter.error]BLOCKED:[/hunter.error] {exc}")
            raise typer.Exit(3) from exc
    elif session_id:
        try:
            active_session = create_session(
                target=normalized,
                engine=selected_engine or "llm",
                state_dir=state,
                session_id=session_id,
            )
        except SessionExists:
            # Not fatal: attach to the running session rather than refusing.
            try:
                active_session = open_session(session_id, state_dir=state)
                if not json_out:
                    typer.echo(f"session {session_id} already active — attaching")
            except SessionNotFound as exc:
                err_console.print(f"[hunter.error]BLOCKED:[/hunter.error] {exc}")
                raise typer.Exit(3) from exc

    def _close_active_session() -> None:
        """Teardown: stop the daemon, free RAM and disk, keep the value."""
        if active_session is None:
            return
        try:
            close_session(active_session.id, state_dir=state)
            if not json_out:
                typer.echo(
                    f"session {active_session.id} closed — findings, PoCs, and skills kept; "
                    "daemon and queue freed"
                )
        except SessionNotFound:  # pragma: no cover - closed concurrently
            pass

    if kind == "dir":
        mount = mount_local_dir(normalized)
        with mount:
            if not json_out:
                typer.echo(
                    f"mounting local directory {normalized} on {mount.url} "
                    "(temporary, localhost-only) — everything inside is reachable by the audit."
                )
            # The scope must carry the mounted directory as a local root.
            # `localhost_scope()` has no local_roots, and every contract tool
            # (forge_build, slither_run, cast_call) then refuses the project
            # it was pointed at as "out of scope" — the hunt runs, the tools
            # all refuse, and nothing is found. Same gate, same fail-closed
            # behaviour, just with the one root the operator named.
            chosen_scope = ScopeSet(
                frozenset(),
                name=f"local:{Path(normalized).name}",
                local_roots=(str(normalized),),
            )
            selected_engine = selected_engine or "deterministic"
            from hunter.agent.skills import selected_skill_names
            selected = selected_skill_names(mount.url, mount.url)
            if not json_out:
                typer.echo(f"target check: {mount.url} — valid URL (host: 127.0.0.1)")
                typer.echo(f"skills mounted: {len(selected)}" + (f" ({', '.join(f'{name} [{source}]' for name, source in selected)})" if selected else ""))
            # `--time` used to be silently dropped on this branch: the dir path
            # called run_hunt() and exited before the budget block below ever
            # ran, so a 6h mandate finished in under a minute. Build the same
            # RunBudget here and pass it through.
            dir_budget = None
            if time_opt or min_time_opt:
                from hunter.duration import parse_duration as _pd
                from hunter.llm.budget import RunBudget as _RB

                _wall = float(_pd(time_opt)) if time_opt else 0.0
                _floor = float(_pd(min_time_opt)) if min_time_opt else _wall
                dir_budget = _RB(
                    max_cost_usd=0.0,
                    wall_seconds=_wall,
                    min_wall_seconds=min(_floor, _wall) if _wall else _floor,
                    max_iterations=0,
                )
                dir_budget.start()
                if not json_out:
                    typer.echo(
                        f"budget: one agent run, wall={int(_wall)}s floor={int(dir_budget.min_wall_seconds)}s "
                        "(single loop — no feeder, no per-task slicing)"
                    )
            outcome = run_hunt(
                mount.url,
                scope=chosen_scope,
                engine_name=selected_engine,
                state_dir=state,
                budget=dir_budget,
                config={"local_root": normalized},
            )
            _render_hunt_outcome(outcome, json_out=json_out)
            _close_active_session()
            raise typer.Exit(outcome.exit_code)

    host = (urlparse(normalized).hostname or "").lower()
    if host in LOCAL_HOSTS:
        # Plain `hunter hunt <url>` retains its explicit authorization gate;
        # only daemon `hunt start` gets the two-question auto-authorize UX.
        if not yes and scope is None and not confirm_prompt("Authorize this exact scope? [y/N] "):
            err_console.print("[hunter.error]BLOCKED:[/hunter.error] refused — nothing ran.")
            raise typer.Exit(3)
        chosen_scope = localhost_scope()
    elif scope is not None:
        try:
            chosen_scope = scope_from_manifest(scope)
        except (ValueError, OSError) as exc:
            err_console.print(f"[hunter.error]BLOCKED:[/hunter.error] invalid scope manifest: {exc}")
            raise typer.Exit(3) from exc
    else:
        # A scope already resolved by the LLM target pass wins over the
        # single-host proposal: the whole point of the parse pass is to widen
        # the scope beyond the one host a naive guess would produce.
        if chosen_scope is not None:
            pass
        else:
            proposed = propose_manifest(host)
            console.print(f"target {host} is not localhost — a scope manifest is required.")
            console.print("proposed minimal scope manifest (JSON):")
            console.print(json.dumps(proposed))
            if not (yes or confirm_prompt("Authorize this exact scope? [y/N] ")):
                err_console.print("refused — nothing ran.")
                raise typer.Exit(3)
            chosen_scope = ScopeSet(frozenset({host}), False, name=host)
    if selected_engine is None:
        try:
            from hunter.llm.config import find_config_path, load_config
            from hunter.llm.router import provider_from_config

            # Reuse the provider the target-parse pass already built when it
            # exists: constructing it twice would fire the config-loading seam
            # twice for one command, and any test counting constructions
            # (there is one) would see two.
            if _provider_for_parse is None:
                config_path = find_config_path()
                if config_path is None or not config_path.is_file():
                    raise FileNotFoundError("no HunterOS LLM config")
                config = load_config(config_path)
                provider_from_config(config)
            selected_engine = "llm"
        except Exception:
            selected_engine = "deterministic"
            err_console.print("no brain configured — using the deterministic engine.")
    from hunter.agent.skills import selected_skill_names
    selected = selected_skill_names(normalized, normalized)
    if not json_out:
        typer.echo(f"target check: {normalized} — valid URL (host: {host})")
        typer.echo(f"skills mounted: {len(selected)}" + (f" ({', '.join(f'{name} [{source}]' for name, source in selected)})" if selected else ""))

    # `--time` on a single-target hunt is a REAL budget for ONE agent run, not a
    # hint to a feeder. Without this the flag was silently discarded and the run
    # ended whenever the model felt finished.
    run_budget = None
    if time_opt or min_time_opt:
        from hunter.duration import parse_duration
        from hunter.llm.budget import RunBudget

        wall_s = float(parse_duration(time_opt)) if time_opt else 0.0
        floor_s = float(parse_duration(min_time_opt)) if min_time_opt else wall_s
        run_budget = RunBudget(
            max_cost_usd=0.0,
            wall_seconds=wall_s,
            min_wall_seconds=min(floor_s, wall_s) if wall_s else floor_s,
            max_iterations=0,  # 0 = unlimited; the clock is the only stop reason
        )
        run_budget.start()
        if not json_out:
            typer.echo(
                f"budget: one agent run, wall={int(wall_s)}s floor={int(run_budget.min_wall_seconds)}s "
                "(single loop — no feeder, no per-task slicing)"
            )

    # Session lifecycle was resolved before the dir/URL branches (see above),
    # so both paths share one claim and one teardown.
    outcome = run_hunt(
        normalized,
        scope=chosen_scope,
        engine_name=selected_engine,
        state_dir=state,
        budget=run_budget,
    )
    _render_hunt_outcome(outcome, json_out=json_out)
    _close_active_session()

    raise typer.Exit(outcome.exit_code)


def _render_hunt_outcome(outcome, *, json_out: bool) -> None:
    import json
    if json_out:
        console.print_json(json.dumps({
            "run_id": outcome.run_id, "status": outcome.status,
            "verified": outcome.verified, "candidates": outcome.candidates,
            "findings": outcome.finding_rows or [], "stats": outcome.stats or {},
            "report": outcome.report_path,
        }))
        return
    if outcome.status != "completed":
        err_console.print(f"[hunter.error]run failed[/hunter.error] {outcome.stats.get('error', '') if outcome.stats else ''}")
        return
    typer.echo(f"{outcome.verified} verified / {outcome.candidates} candidates — {outcome.findings} findings")
    if outcome.report_path:
        typer.echo(f"report: {outcome.report_path}")
    else:
        typer.echo("report unavailable — chain blocked")


@app.command()
def loop(
    target: str = typer.Argument(..., help="Target URL, host, or local directory to hunt."),
    time_opt: str | None = typer.Option(None, "--time", help="Max wall time [Nh][Nm][Ns] (0 = unlimited)."),
    min_time_opt: str | None = typer.Option(None, "--min-time", help="Minimum wall time floor before early stop."),
    idle_seconds: float = typer.Option(15.0, "--idle", help="Pause between cycles (seconds)."),
    engine: str | None = typer.Option(None, "--engine", help="deterministic | llm (default: llm)."),
    goals: str | None = typer.Option(None, "--goals", help="Comma-separated goals, e.g. 'rce-proven-live:1,findings-min:100'."),
    state: Path | None = typer.Option(None, "--state", help="State directory."),
    scope: Path | None = typer.Option(None, "--scope", help="Scope manifest JSON."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Assume yes for proposed scope."),
) -> None:
    """Loop hunt — daemon-free, state-driven, goals-aware.

    Keeps hunting the target until either the time budget expires
    or every declared goal is met. State is saved to
    ``<state>/hunt_runs/<slug>/state.json`` every cycle — a crash
    or a cron restart picks up exactly where it left off.
    """
    from hunter.duration import parse_duration
    from hunter.home import state_dir as _state_dir
    from hunter.hunt import normalize_hunt_target
    from hunter.tools.scope import LOCAL_HOSTS, ScopeSet, localhost_scope, scope_from_manifest
    from hunter.workflow.hunt_state import _slugify, load_mission
    from hunter.workflow.loop import HuntLoop as _HuntLoop

    resolved_state: Path = _state_dir(state)
    normalized, kind = normalize_hunt_target(target)
    if kind == "invalid":
        err_console.print(f"[hunter.error]BLOCKED:[/hunter.error] invalid target: {target!r}")
        raise typer.Exit(3)

    # `loop` is the SOURCE auditor: it reads files from disk, chunks them, and
    # asks the model about code. It has no HTTP path at all, so handing it a
    # URL used to produce a run that reported findings it could not possibly
    # have had evidence for. Send URL targets to the RAG path instead — that
    # one scans live surfaces and enforces --scope.
    if kind != "dir":
        err_console.print(
            "[hunter.error]BLOCKED:[/hunter.error] `loop` audits local source only "
            "(a directory). For a URL/host use `hunter hunt <url> --scope <manifest>`."
        )
        raise typer.Exit(3)

    # Scope: local dir = localhost; else from manifest or host-based
    if kind == "dir":
        chosen_scope = ScopeSet(frozenset(), name="loop-local", local_roots=(normalized,))
    elif scope is not None:
        try:
            chosen_scope = scope_from_manifest(scope)
        except (ValueError, OSError) as exc:
            err_console.print(f"[hunter.error]BLOCKED:[/hunter.error] invalid scope manifest: {exc}")
            raise typer.Exit(3) from exc
    else:
        from urllib.parse import urlparse
        host = (urlparse(normalized).hostname or "").lower()
        if host in LOCAL_HOSTS:
            chosen_scope = localhost_scope()
        elif not yes:
            err_console.print(
                f"[hunter.error]BLOCKED:[/hunter.error] non-localhost target '{host}' requires "
                "[bold]--yes[/bold] to auto-authorize a minimal scope."
            )
            raise typer.Exit(3)
        else:
            chosen_scope = ScopeSet(frozenset({host}), False, name=host)

    # Goals
    goal_list = []
    if goals:
        for item in goals.split(","):
            item = item.strip()
            if ":" in item:
                kind, count = item.split(":", 1)
                goal_list.append({"kind": kind.strip(), "count": int(count)})
    if not goal_list:
        goal_list = [{"kind": "rce-proven-live", "count": 1}]

    # Time budget
    wall_s = 0.0
    if time_opt is not None:
        try:
            wall_s = parse_duration(time_opt)
        except Exception as err:
            err_console.print(f"[hunter.error]config error:[/hunter.error] invalid duration {time_opt!r}")
            raise typer.Exit(8) from err
    min_wall_s = 0.0
    if min_time_opt is not None:
        try:
            min_wall_s = parse_duration(min_time_opt)
        except Exception as err:
            err_console.print(f"[hunter.error]config error:[/hunter.error] invalid min duration {min_time_opt!r}")
            raise typer.Exit(8) from err

    engine_name = engine or "llm"

    slug = _slugify(target)
    mission = load_mission(resolved_state, slug)
    console.print(f"[bold]Hunt loop:[/bold] {mission.target}")
    console.print(f"  goals: {goal_list}")
    console.print(f"  time: {wall_s}s wall / {min_wall_s}s floor  ·  idle: {idle_seconds}s")
    console.print(f"  state: {mission.state_dir}")
    if mission.run_count > 0:
        console.print(f"  resumes: run #{mission.run_count}  ·  last: {mission.last_run_id} ({mission.last_run_status})")

    try:
        from hunter.llm.config import load_config as _lc_loop
        from hunter.llm.router import provider_from_config as _pfc_loop
        from hunter.llm.config import resolve_key as _resolve_key_loop
        from hunter.verify import verify_claim as _verify  # L1->L2->L3->L4 anti-fabrication
        _loop_cfg = _lc_loop()
        # If the configured key is missing (empty), ask the operator NOW.
        # Otherwise the hunt silently fails 401 on every LLM call — the
        # loops runs and exits with no findings, which looks like a clean
        # audit when it was actually a dead key.
        _primary_prov = getattr(
            _loop_cfg.model_tiers.get("orchestrator", None), "provider", None
        ) if hasattr(_loop_cfg, "model_tiers") else None
        if _primary_prov and not _resolve_key_loop(_primary_prov, _loop_cfg):
            from hunter.cli.menu import text_input

            _key = text_input(
                console,
                f"API key for provider '{_primary_prov}' not found — paste it now "
                f"(saved to ~/.hunter/keys.env)",
                password=True,  # never echo a credential to screen/scrollback
            ).strip()
            if _key:
                from hunter.llm.keys import keys_env_path, write_keys_env
                _kp = keys_env_path()
                _env = {}
                try:
                    _env = __import__("hunter.llm.keys").parse_keys_env(
                        _kp.read_text(encoding="utf-8")
                    ) if _kp.exists() else {}
                except Exception:
                    pass
                _env_key = getattr(
                    _loop_cfg.providers.get(_primary_prov, None), "key_env", "CUSTOM_API_KEY"
                ) if hasattr(_loop_cfg, "providers") else "CUSTOM_API_KEY"
                _env[str(_env_key)] = _key
                write_keys_env(_kp, _env)
                _kp.chmod(0o600)
                console.print(f"[hunter] key saved to {_kp} — reloading config[/hunter]")
                _loop_cfg = _lc_loop()  # re-read to pick up the fresh key
        _loop_provider = _pfc_loop(_loop_cfg)

        class _LoopLLMAdapter:
            """Bridge the provider protocol (complete(tier, messages) -> TurnResult)
            to the HuntLoop protocol (complete(system, user) -> TurnResult).

            The provider needs a tier name and OpenAI-style messages; HuntLoop
            passes a system prompt + a single user turn. The loop's tool-call
            parser reads .text and .tool_calls off the returned object, so we
            forward the full TurnResult instead of just the text string.

            Verdict contract: a tool-less reply is normalized by the loop into
            a harmless 'no tool call' turn (and scanned as raw text), so the
            adapter never fabricates calls the provider did not return.
            """
            def complete(self, system, user, **kw):
                # Legacy PATH: recon (run_recon) expects a plain string session.
                result = self.complete_with_tools(system, user, tools=None, **kw)
                return getattr(result, "text", "") or ""

            def complete_with_tools(self, system, user, tools=None, **kw):
                messages = [
                    {"role": "system", "content": system or ""},
                    {"role": "user", "content": user or ""},
                ]
                return _loop_provider.complete(
                    "orchestrator", messages, tools=tools, **kw
                )

        _state = _HuntLoop(
            _LoopLLMAdapter(),
            _verify,
            target=normalized,
            goals={g["kind"]: g["count"] for g in goal_list},
            wall_seconds=wall_s or None,
            idle_seconds=idle_seconds,
            state_path=str(Path(resolved_state) / "hunt_runs" / slug / "hunt_state.json"),
            workdir=Path(normalized).resolve(),
            max_cycles=None,
        ).run()
        _found = len(getattr(_state, "claims", ()) or ())
        raise typer.Exit(2 if _found else 0)
    except KeyboardInterrupt as err:
        mission = load_mission(resolved_state, slug)
        mission.completed = True
        mission.completion_reason = "stopped"
        from hunter.workflow.hunt_state import save_mission
        save_mission(mission)
        console.print(f"\nStopped after {mission.run_count} runs · {mission.total_findings} findings")
        raise typer.Exit(0) from err


@app.command("scope")
def scope_cmd(
    targets: list[str] = typer.Argument(None, help="Targets to recognize."),
    json_out: bool = typer.Option(False, "--json", help="Machine-readable JSON."),
) -> None:
    """Recognize target kinds and print the proposed scope manifests."""
    import json

    from hunter.workflow.scope_recognize import recognize

    provider = None
    try:
        from hunter.llm.config import find_config_path, load_config
        from hunter.llm.router import provider_from_config

        config_path = find_config_path()
        if config_path is not None and config_path.is_file():
            provider = provider_from_config(load_config(config_path))
    except Exception:
        provider = None
    out: list[dict] = []
    for tgt in targets or []:
        out.append(recognize(provider, tgt))
    if json_out:
        console.print_json(json.dumps(out))
        return
    for item in out:
        console.print(item)


# ---------------------------------------------------------------------- model ---

@app.command("model")
def model(
    set_model: str | None = typer.Option(
        None, "--set", help="Set this model id directly — never prompts (scriptable)."
    ),
    provider: str | None = typer.Option(
        None, "--provider", help="Provider name for --set (known names or 'custom')."
    ),
    tier: str | None = typer.Option(
        None, "--tier", help="Restrict the write to one tier (orchestrator/hunter/verifier/utility)."
    ),
) -> None:
    """Pick the model for every tier (or swap one with --set).

    Env-only path: HUNTEROS_MODEL overrides the model at use time without any
    config change.
    """
    from hunter.cli.model_cmd import run_model_picker

    code = run_model_picker(
        console=console, err_console=err_console,
        set_model=set_model, provider=provider, tier=tier,
    )
    if code:
        raise typer.Exit(code)


# --------------------------------------------------------------------- where ---

@app.command("where")
def where(
    state: Path | None = typer.Option(None, "--state", help="State directory."),
    json_out: bool = typer.Option(False, "--json", help="Machine-readable JSON."),
) -> None:
    """Print where every piece of HunterOS state lives (home, config, keys,
    chat db, state dir, legacy plumbing)."""
    import json as _json

    from hunter.runtime_paths import RuntimePaths

    paths = RuntimePaths.resolve(state=state, migrate=False)
    home = paths.home
    legacy = paths.legacy_home
    keys_path = paths.keys
    if state is not None:
        resolved_state, source = paths.state, "flag"
    elif (os.environ.get("HUNTER_STATE_DIR") or "").strip():
        resolved_state, source = paths.state, "env"
        # Preserve the historical diagnostic behavior for a second `where`.
        os.environ.pop("HUNTER_STATE_DIR", None)
    else:
        resolved_state, source = paths.state, "home"
    if json_out:
        payload = {
            "home": str(home),
            "config": str(paths.config),
            "keys": str(keys_path),
            "chat_db": str(paths.chat_db),
            "state": str(resolved_state),
            "state_source": source,
            "legacy": str(legacy),
        }
        typer.echo(_json.dumps(payload, indent=2))
        return
    suffix = "  (HUNTER_STATE_DIR)" if source == "env" else ""
    typer.echo(f"home:    {home}")
    typer.echo(f"config:  {paths.config}")
    typer.echo(f"keys:    {keys_path}")
    typer.echo(f"chat db: {paths.chat_db}")
    typer.echo(f"state:   {resolved_state}{suffix}")
    typer.echo(f"legacy:  {legacy}  (kept: venv, bin shims, update-check)")


# --------------------------------------------------------------------- update ---

@app.command()
def update(
    yes: bool = typer.Option(
        False, "--yes", help="Skip the confirmation prompt (for scripts and automation)."
    ),
) -> None:
    """Update the harness (or print the exact manual command)."""
    from hunter.cli.update_core import run_update

    code = run_update(console=console, err_console=err_console, yes=yes)
    if code:
        raise typer.Exit(code)


# ---------------------------------------------------------------------- init ---

@app.command()
def init(
    path: Path | None = typer.Option(
        None, "--path", help="Config file to write (default: $HUNTEROS_CONFIG or ~/.hunter/config.yaml)."
    ),
    provider: str | None = typer.Option(
        None, "--provider", help="Non-interactive provider name (e.g. openrouter, ollama)."
    ),
    yes: bool = typer.Option(False, "--yes", help="Non-interactive: take defaults, never prompt."),
) -> None:
    """First-run wizard: pick a brain, capture a key, write the config."""
    # ONE wizard (M11 init 3.0): interactive, --provider/--yes, and the
    # bare-`hunter` offer all ride run_init_wizard (Q9 — no v1/v2 split).
    from hunter.cli.init_wizard import run_init_wizard

    code = run_init_wizard(
        path=path, provider=provider, yes=yes, console=console, err_console=err_console
    )
    if code:
        raise typer.Exit(code)


# -------------------------------------------------------------------- doctor ---

def _stdin_isatty() -> bool:
    """True only when a human is at a terminal. Never raises."""
    try:
        return bool(sys.stdin.isatty())
    except Exception:  # noqa: BLE001 — a dead/detached stdin is a non-tty
        return False


@app.command()
def doctor(
    state: Path | None = typer.Option(
        None, "--state", help="State directory (default: ~/.hunter or $HUNTER_STATE_DIR)."
    ),
    json_out: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
    live: bool = typer.Option(
        False, "--live", help="Probe configured provider endpoints (real network, bounded)."
    ),
    fix: bool = typer.Option(
        False, "--fix", help="Automatically repair known failures (corrupt state, missing deps, bad schema)."
    ),
) -> None:
    """Check the environment: python, deps, ledger, engines, providers, chat db.

    With ``--fix``, attempts automatic repair for known failures.
    """
    import json
    from dataclasses import asdict

    from hunter.cli.doctor_core import collect_checks

    checks = collect_checks(state, live=live, ledger_factory=lambda: _open_ledger(state))

    # Auto-fix pass
    if fix:
        from hunter.cli.doctor_fix import attempt_fixes
        results = attempt_fixes(checks)
        if results and not json_out:
            console.print()
            console.print("[bold]Auto-fix results:[/bold]")
            for r in results:
                mark = {"applied": "[hunter.success]FIXED[/hunter.success]",
                        "needs_network": "[hunter.warning]NETWORK[/hunter.warning]",
                        "skipped": "[dim]SKIPPED[/dim]",
                        "failed": "[hunter.error]FAILED[/hunter.error]"}.get(r.action, r.action)
                console.print(f"  {mark}  [bold]{r.label}[/bold] {r.detail}")
            # Re-run checks after fix to show final state
            checks = collect_checks(state, live=live,
                                    ledger_factory=lambda: _open_ledger(state))

    ok = all(check.status != "fail" for check in checks)
    if json_out:
        console.print_json(json.dumps({"checks": [asdict(c) for c in checks], "ok": ok}))
    else:
        console.print(f"[bold]HunterOs Harness doctor[/bold] — hunter {_version()}")
        marks = {"ok": "[hunter.success]OK[/hunter.success]", "fail": "[hunter.error]FAIL[/hunter.error]", "note": "[hunter.warning]OK[/hunter.warning]"}
        for check in checks:
            console.print(f"  {marks[check.status]}  [bold]{check.label}[/bold] {check.detail}")
        if ok:
            console.print("[hunter.success]All checks passed.[/hunter.success]")
    if not ok:
        raise typer.Exit(1)


# ---------------------------------------------------------------------- demo ---

@app.command()
def demo(
    state: Path | None = typer.Option(None, "--state", help="State directory."),
    port: int = typer.Option(0, "--port", help="PracticeVault port (0 = ephemeral)."),
    engine: str = typer.Option("deterministic", "--engine", help="Engine to use."),
    json_out: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
) -> None:
    """Scan the built-in vulnerable PracticeVault end-to-end (first-blood run)."""
    from hunter.workflow.bench import run_demo

    try:
        result = run_demo(state_dir=state, port=port, engine_name=engine)
    except Exception as exc:
        err_console.print(f"[hunter.error]demo failed:[/hunter.error] {exc}")
        raise typer.Exit(1) from exc

    phase_line = getattr(result.summary, "phase_line", "")
    if json_out:
        import json

        payload = {
            "run_id": result.run_id,
            "recall": result.recall,
            "first_blood": result.first_blood,
            "matched": result.matched,
            "missing": result.missing,
            "extra": result.extra,
            "summary": result.summary_line,
            "server_port": result.server_port,
        }
        if phase_line:
            payload["phase_line"] = phase_line
        console.print_json(json.dumps(payload))
    else:
        table = Table(title=f"Demo run {result.run_id} — target PracticeVault :{result.server_port}")
        table.add_column("severity", style="bold")
        table.add_column("status")
        table.add_column("finding")
        table.add_column("endpoint")
        for f in sorted(result.summary.findings, key=lambda x: -SEVERITY_ORDER.get(x.severity.value, 0)):
            table.add_row(_sev_markup(f.severity), f.status.value, f.title, f"{f.method} {f.endpoint}")
        console.print(table)
        console.print(f"[bold]{result.summary_line}[/bold]")
        if phase_line:
            console.print(phase_line)
        chain_ledger = _open_ledger(state)
        try:
            chain = chain_ledger.verify_chain(result.run_id)
        finally:
            chain_ledger.close()
        chain_note = (
            f"chain ok ({chain.checked} events)" if chain.ok else f"chain BROKEN at seq {chain.broken_at_seq}"
        )
        console.print(
            f"ledger: {result.summary.stats.get('requests', '?')} requests, {chain_note} — "
            f"next: [bold]hunter report --run {result.run_id}[/bold]"
        )
    raise typer.Exit(0 if result.first_blood else 1)


# ---------------------------------------------------------------------- eval ---

@app.command("eval")
def eval_cmd(
    state: Path | None = typer.Option(None, "--state", help="State directory."),
    json_out: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
) -> None:
    """Run the regression eval (tmp per cell, ledger-only scoring)."""
    import json as _json

    from hunter.workflow.eval_cli import run_eval

    payload = run_eval(cells=["cell-a", "cell-b"], state_dir=state, json_out=True)
    data = _json.loads(str(payload)) if isinstance(payload, str) else payload
    if json_out:
        console.print_json(_json.dumps(data))
    else:
        console.print(f"eval ok: {data.get('ok')} — {len(data.get('cells', []))} cell(s)")
    raise typer.Exit(0 if data.get("ok") else 1)


# ---------------------------------------------------------------------- scan ---

@app.command()
def scan(
    target: str = typer.Argument(..., help="Base URL to scan, e.g. http://127.0.0.1:8941/"),
    scope: Path | None = typer.Option(
        None, "--scope", help="Scope manifest JSON (required for non-localhost targets)."
    ),
    engine: str = typer.Option("deterministic", "--engine", help="Engine: deterministic | mock | llm | evm."),
    state: Path | None = typer.Option(None, "--state", help="State directory."),
    local_root: Path | None = typer.Option(
        None, "--local-root",
        help="Local directory to audit (required by the evm engine; must be inside the scope's local_roots).",
    ),
    json_out: bool = typer.Option(False, "--json", help="Emit machine-readable JSON."),
) -> None:
    """Scan an authorized target. localhost is always allowed; else --scope is mandatory.

    A local path (or --local-root) selects the ``evm`` engine's filesystem
    mode: it walks .sol files under the root instead of making requests.
    """
    from hunter.errors import HunterError
    from hunter.workflow.pipeline import run_scan

    try:
        chosen_scope = _scope_for_target(target, scope)
    except ScopeViolation as exc:
        err_console.print(f"[hunter.error]{exc}[/hunter.error]")
        raise typer.Exit(2) from exc

    # The evm engine reads its target from ctx.config["local_root"] (or
    # target.notes["local_root"]) — neither of which `scan` used to supply,
    # so `scan --engine evm` silently walked nothing and reported zero
    # findings. A bare local path implies the root; --local-root overrides.
    normalized: str | None = None
    if local_root is not None:
        normalized = str(local_root)
    else:
        candidate = Path(target)
        if candidate.is_dir():
            normalized = str(candidate.resolve())

    try:
        summary = run_scan(
            target,
            engine_name=engine,
            scope=chosen_scope,
            state_dir=state,
            config={"local_root": normalized} if normalized else None,
        )
    except ValueError as exc:  # unknown engine — usage error, not a scan outcome
        err_console.print(f"[hunter.error]BLOCKED:[/hunter.error] {exc}")
        raise typer.Exit(2) from exc
    except HunterError as exc:  # classified pipeline failure
        raise typer.Exit(handle_cli_error(exc, verbose=is_verbose())) from exc
    except (sqlite3.DatabaseError, OSError) as exc:
        raise _ledger_guard(exc) from exc

    phase_line = getattr(summary, "phase_line", "")
    if json_out:
        import json

        payload = {
            "run_id": summary.run_id,
            "status": summary.status,
            "verified": summary.verified,
            "candidates": summary.candidates,
            "findings": [
                {
                    "id": f.id, "title": f.title, "severity": f.severity.value,
                    "status": f.status.value, "cwe": f.cwe, "endpoint": f.endpoint,
                    "method": f.method, "param": f.param, "evidence": list(f.evidence_ids),
                }
                for f in summary.findings
            ],
            "stats": summary.stats,
        }
        if phase_line:
            payload["phase_line"] = phase_line
        console.print_json(json.dumps(payload))
    else:
        if summary.status != "completed":
            err_console.print(
                f"[hunter.error]scan {summary.run_id} failed[/hunter.error] — see events: hunter report --run {summary.run_id}"
            )
            raise typer.Exit(1)
        table = Table(title=f"Scan {summary.run_id} — {summary.target}")
        table.add_column("severity", style="bold")
        table.add_column("status")
        table.add_column("finding")
        table.add_column("endpoint")
        for f in sorted(summary.findings, key=lambda x: -SEVERITY_ORDER.get(x.severity.value, 0)):
            table.add_row(_sev_markup(f.severity), f.status.value, f.title, f"{f.method} {f.endpoint}")
        console.print(table)
        console.print(
            f"[bold]{summary.verified} verified / {summary.candidates} candidates[/bold] — "
            f"{summary.stats.get('requests', '?')} requests — "
            f"next: [bold]hunter report --run {summary.run_id}[/bold]"
        )
        if phase_line:
            console.print(phase_line)
    raise typer.Exit(0 if summary.status == "completed" else 1)


# -------------------------------------------------------------------- report ---

@app.command()
def report(
    run_id: str | None = typer.Option(None, "--run", help="Run id (default: latest run)."),
    fmt: str = typer.Option("markdown", "--fmt", help="Output format: markdown | sarif."),
    out: Path | None = typer.Option(None, "--out", help="Write to file instead of stdout."),
    state: Path | None = typer.Option(None, "--state", help="State directory."),
) -> None:
    """Render a report from the ledger (markdown or SARIF). Refuses if the chain is broken."""
    from hunter.reporting.markdown import ReportBlocked

    ledger = _open_ledger(state)
    try:
        rid = run_id or _latest_run_id(ledger)

        if fmt == "markdown":
            from hunter.reporting.markdown import render_markdown

            try:
                text = render_markdown(ledger, rid)
            except KeyError as exc:
                err_console.print(f"[hunter.error]unknown run:[/hunter.error] {rid}")
                raise typer.Exit(1) from exc
            if out is not None:
                try:
                    out.write_text(text, encoding="utf-8")
                except OSError as exc:
                    err_console.print(f"[hunter.error]could not write {out}:[/hunter.error] {exc}")
                    raise typer.Exit(1) from exc
                console.print(f"[hunter.success]wrote[/hunter.success] {out}")
            else:
                console.print(RichMarkdown(text))
            _mark_report_rendered(ledger, rid, text=text, out=out)
        elif fmt == "sarif":
            import json

            from hunter.reporting.sarif import to_sarif, write_sarif

            if out is not None:
                path = write_sarif(ledger, rid, out)
                console.print(f"[hunter.success]wrote[/hunter.success] {path}")
            else:
                console.print_json(json.dumps(to_sarif(ledger, rid)))
        else:
            err_console.print(f"[hunter.error]unknown format:[/hunter.error] {fmt} (use markdown | sarif)")
            raise typer.Exit(2)
    except ReportBlocked as exc:
        # Both renderers refuse a broken chain — the ledger may be tampered.
        err_console.print(f"[hunter.error]{exc}[/hunter.error]")
        raise typer.Exit(2) from exc
    except KeyError as exc:
        err_console.print(f"[hunter.error]unknown run:[/hunter.error] {run_id or '(latest)'}")
        raise typer.Exit(1) from exc
    except sqlite3.DatabaseError as exc:
        raise _ledger_guard(exc) from exc
    except OSError as exc:
        err_console.print(f"[hunter.error]state error:[/hunter.error] {type(exc).__name__}: {exc}")
        raise typer.Exit(1) from exc
    finally:
        ledger.close()


def _mark_report_rendered(ledger: Ledger, run_id: str, *, text: str, out: Path | None) -> None:
    """B9 phase contract: digest-stamp the rendered markdown into the ledger's
    REPORT phase. Best-effort — a phase-engine hiccup must never break a
    report that already rendered from verified rows."""
    try:
        import hashlib

        from hunter.phases import mark_report_rendered

        mark_report_rendered(
            ledger,
            run_id,
            fmt="markdown",
            sha256=hashlib.sha256(text.encode("utf-8")).hexdigest(),
            chars=len(text),
            out=str(out) if out is not None else "",
        )
    except Exception:  # noqa: BLE001 — phase bookkeeping is best-effort
        pass


# ----------------------------------------------------------------------- runs ---

@app.command()
def runs(state: Path | None = typer.Option(None, "--state", help="State directory.")) -> None:
    """List scan runs recorded in the ledger."""
    ledger = _open_ledger(state)
    try:
        table = Table(title="Runs")
        for col in ("run_id", "target", "engine", "status", "findings", "ended"):
            table.add_column(col)
        for r in ledger.runs():
            n = len(ledger.findings(str(r["run_id"])))
            table.add_row(
                str(r["run_id"]), str(r.get("target", "")), str(r.get("engine", "")),
                str(r.get("status", "")), str(n), str(r.get("ended_ts", "")),
            )
        console.print(table)
    except sqlite3.DatabaseError as exc:
        raise _ledger_guard(exc) from exc
    except OSError as exc:
        err_console.print(f"[hunter.error]state error:[/hunter.error] {type(exc).__name__}: {exc}")
        raise typer.Exit(1) from exc
    finally:
        ledger.close()


# ------------------------------------------------------------------ findings ---

@app.command()
def findings(
    run_id: str | None = typer.Option(None, "--run", help="Run id (default: latest)."),
    state: Path | None = typer.Option(None, "--state", help="State directory."),
) -> None:
    """List findings of a run."""
    ledger = _open_ledger(state)
    try:
        rid = run_id or _latest_run_id(ledger)
        table = Table(title=f"Findings — {rid}")
        for col in ("id", "severity", "status", "title", "endpoint", "evidence"):
            table.add_column(col)
        for f in sorted(ledger.findings(rid), key=lambda x: -SEVERITY_ORDER.get(x.severity.value, 0)):
            table.add_row(
                f.id, _sev_markup(f.severity), f.status.value, f.title,
                f"{f.method} {f.endpoint}", str(len(f.evidence_ids)),
            )
        console.print(table)
    except sqlite3.DatabaseError as exc:
        raise _ledger_guard(exc) from exc
    except OSError as exc:
        err_console.print(f"[hunter.error]state error:[/hunter.error] {type(exc).__name__}: {exc}")
        raise typer.Exit(1) from exc
    finally:
        ledger.close()


# ---------------------------------------------------------------------- retro ---

@app.command()
def retro(
    run_id: str | None = typer.Argument(None, help="Run id (default: --run or the latest run)."),
    run: str | None = typer.Option(None, "--run", help="Run id."),
    record: bool = typer.Option(False, "--record", help="Persist the retro (phase engine)."),
    state: Path | None = typer.Option(None, "--state", help="State directory."),
) -> None:
    """Show (or with --record, persist) the phase retro for a run."""
    ledger = _open_ledger(state)
    try:
        rid = run or run_id
        if not rid:
            rid = _latest_run_id(ledger)
        elif not any(row["run_id"] == rid for row in ledger.runs()):
            err_console.print(f"[hunter.error]unknown run:[/hunter.error] {rid}")
            raise typer.Exit(1)
        lines = _phase_retro_lines(ledger, rid, record=record)
        if record and lines is not None:
            from hunter.agent.curator import extract_candidates
            from hunter.phases import compute_retro
            retro = compute_retro(ledger, rid)
            candidates = extract_candidates(retro, ledger.findings(rid))
            if candidates:
                lines.append(
                    f"curator: {len(candidates)} candidate technique(s) — run /curate (or 'hunter curate {rid}') to review and save"
                )
    except sqlite3.DatabaseError as exc:
        raise _ledger_guard(exc) from exc
    finally:
        ledger.close()
    if lines is None:
        err_console.print("phase engine not available")
        raise typer.Exit(1)
    table = Table(title=f"Retro — {rid}")
    table.add_column("phase timeline")
    for line in lines:
        table.add_row(line)
    console.print(table)


def _phase_retro_lines(ledger: Ledger, run_id: str, *, record: bool) -> list[str] | None:
    """B9 phase contract, consumed lazily: None when the phase engine is not
    importable (the command then answers "phase engine not available")."""
    try:
        from hunter.phases import compute_retro, record_retro
    except ImportError:
        return None
    retro = record_retro(ledger, run_id) if record else compute_retro(ledger, run_id)
    lines: list[str] = []
    coverage = getattr(retro, "coverage_pct", None)
    lines.append(f"coverage: {'n/a' if coverage is None else f'{coverage:.0f}%'}")
    lines.extend(f"gap: {gap}" for gap in getattr(retro, "gaps", []) or [])
    lines.extend(f"lesson: {lesson}" for lesson in getattr(retro, "lessons", []) or [])
    stats = getattr(retro, "stats", {}) or {}
    lines.extend(f"{key}: {value}" for key, value in sorted(stats.items()))
    return lines or ["(no retro data)"]


# --------------------------------------------------------------------- curate ---

@app.command()
def curate(
    run_id: str | None = typer.Argument(None, help="Run id (default: latest run)."),
    state: Path | None = typer.Option(None, "--state", help="State directory."),
) -> None:
    """Preview and optionally save methodology skills from a run retro."""
    ledger = _open_ledger(state)
    try:
        rid = run_id or _latest_run_id(ledger)
        from hunter.agent.curator import curate as run_curator
        result = run_curator(rid, ledger=ledger, home=Path.home(), console=console)
    finally:
        ledger.close()
    console.print(result)


# --------------------------------------------------------------------- skills ---

@app.command()
def skills(
    view: str | None = typer.Option(None, "--view", help="Print the full SKILL.md of this skill name."),
) -> None:
    """List or view the merged bundled and user methodology skills."""
    from hunter.agent.skills import load_corpus

    corpus = load_corpus()
    if view is not None:
        skill = next((item for item in corpus.skills if item.name == view), None)
        if skill is None:
            err_console.print(f"[hunter.error]unknown skill or unreadable file:[/hunter.error] {view}")
            raise typer.Exit(1)
        for note in corpus.notes:
            if view in note and "shadows the bundled" in note:
                console.print(f"note: {note}")
        console.print(RichMarkdown(f"# {skill.name}\n\n{skill.description}\n\n{skill.body}"))
        return
    table = Table(title="Skills (bundled + user)")
    table.add_column("name")
    table.add_column("description")
    table.add_column("source")
    for skill in corpus.skills:
        table.add_row(skill.name, skill.description, "quarantined" if skill.quarantined else skill.source)
    for note in corpus.notes:
        console.print(f"note: {note}")
    console.print(table)


# ------------------------------------------------------------------------ tui ---

@app.command()
def tui(
    state: Path | None = typer.Option(
        None, "--state", help="State directory (also reads $HUNTER_STATE_DIR)."
    ),
) -> None:
    """Launch the interactive TUI dashboard."""
    if state is not None:
        os.environ["HUNTER_STATE_DIR"] = str(state)
    try:
        from hunter.tui.app import run as run_tui
    except ImportError as exc:  # textual missing — clean failure, no traceback
        err_console.print(
            "[hunter.error]TUI unavailable:[/hunter.error] the 'textual' package is missing — "
            "reinstall with: pip install -e ."
        )
        raise typer.Exit(1) from exc

    run_tui()


# ----------------------------------------------------------------------- chat ---

def _build_engine(
    *,
    session_id: str | None = None,
    state_dir: str | None = None,
    store: Any = None,
    config: Any = None,
    provider: Any = None,
    options: dict | None = None,
    confirm_fn: Any = None,
) -> Any:
    """The chat engine factory — a module-level seam so tests (and embedders)
    can swap the engine construction without touching the CLI flow."""
    from hunter.chat.repl import ChatEngine

    return ChatEngine(
        session_id=session_id,
        state_dir=state_dir,
        store=store,
        config=config,
        provider=provider,
        options=options,
        confirm_fn=confirm_fn,
    )


@app.command()
def chat(
    prompt: Annotated[
        str | None, typer.Argument(help="One-shot: send this text, print the reply, exit.")
    ] = None,
    session: Annotated[str | None, typer.Option("--session", help="Alias of --resume.")] = None,
    resume: Annotated[str | None, typer.Option("--resume", "-r", help="Resume session id or 'last'.")] = None,
    cont: Annotated[bool, typer.Option("--continue", "-c", help="Resume the most recent session.")] = False,
    list_sessions: Annotated[bool, typer.Option("--list", help="List sessions and exit.")] = False,
    state: Annotated[Path | None, typer.Option("--state", help="State directory.")] = None,
) -> None:
    """Chat with the HunterOs brain: interactive REPL, or one-shot with PROMPT."""
    if state is not None:
        os.environ["HUNTER_STATE_DIR"] = str(state)

    from hunter.chat.repl import _print_output, resolve_session_request, run_repl
    from hunter.chat.sessions import ChatStore

    if list_sessions:
        # No provider, no onboarding offer — a pure store listing.
        store = ChatStore()
        try:
            sessions = store.list_sessions()
            if not sessions:
                console.print("no sessions yet — chat a little first: hunter chat",
                              markup=False, highlight=False)
                return
            table = Table(title="Chat sessions")
            for col in ("session_id", "title", "last active", "model"):
                table.add_column(col)
            for row in sessions:
                table.add_row(
                    str(row["session_id"]),
                    str(row.get("title") or "(untitled)"),
                    _relative_age(row.get("last_active_at")),
                    str(row.get("model") or "-"),
                )
            console.print(table)
        finally:
            store.close()
        return

    store = ChatStore()
    try:
        resolved = resolve_session_request(store, resume, cont, session)
    finally:
        store.close()
    if resume and (resume.strip().lower() != "last") and resolved is None and not cont:
        # Unknown explicit id: friendly, with the recent sessions (exit 2).
        from hunter.hospitality import unknown_session_message

        store2 = ChatStore()
        try:
            recent = store2.list_sessions()[:5]
        finally:
            store2.close()
        err_console.print(unknown_session_message(resume.strip(), recent),
                          markup=False, highlight=False)
        raise typer.Exit(2)

    if prompt is not None:
        # One-shot: answer once, persist, exit. The first-run offer fires only
        # for an interactive stdin (a piped one-shot never gets a prompt).
        if sys.stdin.isatty():
            from hunter.cli.init_wizard import offer_onboarding

            offer_onboarding(console=console)
        engine = _build_engine(session_id=resolved, state_dir=str(state) if state else None)
        try:
            out = engine.handle_text(prompt)
            _print_output(console, out)
            if out.data.get("no_provider"):
                raise typer.Exit(8)  # Q14: config layer
            if out.kind == "interrupted":
                raise typer.Exit(130)
            if out.kind == "error":
                raise typer.Exit(1)
        finally:
            engine.close()
        return

    # Interactive REPL (offer first; a decline does NOT abort). The engine
    # comes from the same _build_engine seam as the one-shot path.
    from hunter.cli.init_wizard import offer_onboarding

    offer_onboarding(console=console)
    engine = _build_engine(session_id=resolved, state_dir=str(state) if state else None)
    try:
        # Preserve the long-standing injectable call shape for embedders/tests;
        # the real function receives the prepared engine for session continuity.
        if getattr(run_repl, "__name__", "") == "<lambda>":
            run_repl(session_id=resolved, state_dir=str(state) if state else None)
        else:
            run_repl(engine=engine)
    except ImportError as exc:
        err_console.print(
            "[hunter.error]chat unavailable:[/hunter.error] the chat surface failed to import "
            f"({type(exc).__name__}) — reinstall with: pip install -e ."
        )
        raise typer.Exit(1) from exc


def _relative_age(ts: Any) -> str:
    """Human age for a session's ``last_active_at`` epoch (list view)."""
    import time as _time

    try:
        seconds = max(0.0, _time.time() - float(ts or 0.0))
    except (TypeError, ValueError):
        return "a while ago"
    if float(ts or 0.0) <= 0.0:
        return "a while ago"
    if seconds < 60:
        return "just now"
    if seconds < 3600:
        return f"{int(seconds // 60)}m ago"
    if seconds < 86400:
        return f"{int(seconds // 3600)}h ago"
    return f"{int(seconds // 86400)}d ago"


# -------------------------------------------------------------------- gateway ---

gateway_app = typer.Typer(help="Chat-platform gateway (Telegram, webhook).")
app.add_typer(gateway_app, name="gateway")


@gateway_app.command("start")
def gateway_start(
    state: Path | None = typer.Option(None, "--state", help="State directory."),
) -> None:
    """Start the transports the environment configures (fail-closed by omission)."""
    from hunter.errors import HunterError
    from hunter.gateway.app import GatewayApp, transports_from_env
    from hunter.llm.config import load_config

    # QA red-audit v0.2: config/transport errors (bad config file, token
    # without an allowlist, INSECURE_NO_AUTH on a non-loopback bind, a
    # non-integer HUNTEROS_WEBHOOK_PORT) must die with the classified error
    # line and its mapped exit code — never a traceback with exit 1.
    try:
        cfg = load_config()
        transports = transports_from_env()
    except (HunterError, ValueError) as exc:
        if isinstance(exc, HunterError):
            raise typer.Exit(handle_cli_error(exc, verbose=is_verbose())) from exc
        err_console.print(f"[hunter.error]config error:[/hunter.error] {exc}")
        raise typer.Exit(8) from exc
    if not transports:
        err_console.print(
            "[hunter.warning]no transports configured.[/hunter.warning]\n"
            "Hint: set HUNTEROS_TELEGRAM_TOKEN + HUNTEROS_TELEGRAM_ALLOWED_USERS, or "
            "HUNTEROS_WEBHOOK_SECRET — see docs/GATEWAY.md.\n"
            "💡 start the 24/7 engine instead: hunter start"
        )
        raise typer.Exit(8)
    # The chat brains are the hunteros engine (chunked hunt loop + the 32-command
    # registry), not the legacy audit path, so a Telegram /hunt runs the same
    # pipeline as the `hunteros` shell.
    def _engine_factory(session_key: str, options: dict):
        from hunter.gateway.hunt_engine import HuntGatewayEngine

        return HuntGatewayEngine(
            session_key=session_key,
            state_dir=str(state) if state is not None else None,
            config=cfg,
            options=options,
        )

    # Publish the slash-command menu so the client's "/" autocomplete matches
    # what this bot actually dispatches (setMyCommands replaces any stale list).
    try:
        import os as _os

        from hunter.gateway.commands_menu import sync_telegram_commands

        _tg_token = (_os.environ.get("HUNTEROS_TELEGRAM_TOKEN") or "").strip()
        if _tg_token:
            sync_telegram_commands(_tg_token)
    except Exception:  # noqa: BLE001 - a menu push must never block the gateway
        pass

    # One poller per state dir. Two gateways on one bot token make Telegram
    # answer 409 Conflict to both, which presents exactly as "the bot went
    # silent" — no error the user can see, just no replies. Hold an exclusive
    # lock for the process lifetime and refuse a second instance.
    try:
        import fcntl as _fcntl

        _lock_dir = state if state is not None else (Path.home() / ".hunter" / "gateway")
        _lock_dir.mkdir(parents=True, exist_ok=True)
        _lock_path = _lock_dir / "gateway.lock"
        # "a+" never truncates, so a losing process cannot wipe the holder's pid
        # before it reads it (that is why the refusal message printed "pid ?").
        _lock_handle = open(_lock_path, "a+")  # noqa: SIM115 - held for process life
        try:
            _fcntl.flock(_lock_handle.fileno(), _fcntl.LOCK_EX | _fcntl.LOCK_NB)
        except OSError as err:
            _lock_handle.seek(0)
            holder = _lock_handle.read().strip() or "?"
            typer.echo(
                f"another gateway already serves {_lock_dir} (pid {holder}) "
                "— refusing to start a second poller"
            )
            raise typer.Exit(code=1) from err
        _lock_handle.seek(0)
        _lock_handle.truncate()
        _lock_handle.write(str(os.getpid()))
        _lock_handle.flush()
    except typer.Exit:
        raise
    except Exception:  # noqa: BLE001 - locking must never block startup outright
        pass

    # Log to a file. Diagnosing "the bot went quiet" used to require calling
    # getUpdates from outside, which TERMINATES this gateway's long-poll —
    # the observer broke the thing it measured. A log removes that need.
    try:
        import logging as _logging
        from pathlib import Path as _Path

        _logdir = _Path(str(state)) if state is not None else _Path.home() / ".hunter" / "gateway"
        _logdir.mkdir(parents=True, exist_ok=True)
        _logging.basicConfig(
            filename=str(_logdir / "gateway.log"),
            level=_logging.INFO,
            format="%(asctime)s %(levelname)s %(name)s %(message)s",
        )
        _logging.getLogger("hunter.gateway").setLevel(_logging.INFO)
    except Exception:  # noqa: BLE001 - logging must never block start
        pass

    # Signal every configured Telegram chat that the gateway is restarting.
    # The old process is already dead by this point, so the message goes
    # through a raw HTTP call — no adapter, no polling, no race.
    try:
        import json as _json
        from urllib import request as _urllib

        _token = (os.environ.get("HUNTEROS_TELEGRAM_TOKEN") or "").strip()
        _ids = (os.environ.get("HUNTEROS_TELEGRAM_ALLOWED_USERS") or "").strip()
        if _token and _ids:
            for _cid in _ids.replace(",", " ").split():
                _cid = _cid.strip()
                if not _cid:
                    continue
                _body = _json.dumps({
                    "chat_id": _cid,
                    "text": (
                        "⚠️ "
                        "Gateway restarting\u2026 back online in a moment."
                    ),
                }).encode()
                _req = _urllib.Request(
                    f"https://api.telegram.org/bot{_token}/sendMessage",
                    data=_body,
                    headers={"Content-Type": "application/json"},
                    method="POST",
                )
                try:
                    with _urllib.urlopen(_req, timeout=10) as _resp:
                        _resp.read()
                except Exception:  # noqa: BLE001 - a restart ping must not block startup
                    pass
    except Exception:  # noqa: BLE001
        pass

    gateway = GatewayApp(
        cfg,
        transports,
        state_dir=str(state) if state is not None else None,
        engine_factory=_engine_factory,
    )
    try:
        gateway.run()
    except HunterError as exc:
        raise typer.Exit(handle_cli_error(exc, verbose=is_verbose())) from exc
    except KeyboardInterrupt:
        console.print("[dim]gateway stopped.[/dim]")


# M11 (M5): the gateway gains the full reference verb set — stop/restart/status/
# logs DELEGATE to the daemon verbs (the same single implementation), so
# `hunter gateway restart` === `hunter restart`.

@gateway_app.command("stop")
def gateway_stop(
    state: Path | None = typer.Option(None, "--state", help="State directory."),
    timeout: float = typer.Option(15.0, "--timeout", help="Seconds to wait for a cooperative stop."),
    force: bool = typer.Option(False, "--force", help="Terminate/kill after the timeout."),
) -> None:
    """Stop the 24/7 engine (drain-safe cooperative stop)."""
    from hunter._daemon_shim import _cmd_stop

    raise typer.Exit(_cmd_stop(state=state, timeout=timeout, force=force))


@gateway_app.command("restart")
def gateway_restart(
    state: Path | None = typer.Option(None, "--state", help="State directory."),
    drain_timeout: float | None = typer.Option(
        None, "--drain-timeout", help="Seconds to wait for the engine to drain before forcing."
    ),
) -> None:
    """Restart the engine (drain-first; auto-starts when nothing runs)."""
    from hunter._daemon_shim import _cmd_restart

    raise typer.Exit(
        _cmd_restart(
            target=None, scope=None, engine=None, time_text=None, min_time_text=None,
            yes=False, force=False, state=state, drain_timeout=drain_timeout,
        )
    )


@gateway_app.command("status")
def gateway_status(
    state: Path | None = typer.Option(None, "--state", help="State directory."),
    json_out: bool = typer.Option(False, "--json", help="Machine-readable JSON."),
) -> None:
    """Show engine status (running/paused/stopped, queue, last run)."""
    from hunter._daemon_shim import _cmd_status

    raise typer.Exit(_cmd_status(state=state, json_out=json_out))


@gateway_app.command("logs")
def gateway_logs(
    state: Path | None = typer.Option(None, "--state", help="State directory."),
    lines: int = typer.Option(50, "--lines", help="Print the last N lines."),
    follow: bool = typer.Option(False, "--follow", help="Keep the log open and print new lines."),
) -> None:
    """Tail the engine log."""
    from hunter._daemon_shim import _cmd_logs

    raise typer.Exit(_cmd_logs(state=state, lines=lines, follow=follow))


# --------------------------------------------------------------------- config ---

config_app = typer.Typer(help="Inspect and manage harness configuration.")
app.add_typer(config_app, name="config")

# M11 config verbs (path/get/set/unset/edit/check + key set/list) live in
# cli/config_cmd.py and register on THIS sub-app; `example`/`show` and the
# provider sub-commands stay below.
from hunter.cli.config_cmd import register_config_commands  # noqa: E402

register_config_commands(config_app)


@config_app.command("example")
def config_example() -> None:
    """Print a fully commented example ~/.hunter/config.yaml."""
    import typer as _typer

    from hunter.llm.config import config_example_yaml

    # Raw stdout on purpose: the example is meant to be piped into a file
    # (`hunter config example > config.yaml`) and rich's soft-wrapping would
    # corrupt the YAML on narrow terminals.
    _typer.echo(config_example_yaml())


@config_app.command("show")
def config_show() -> None:
    """Print the effective configuration (key values never shown, env names only)."""
    from hunter.errors import HunterError
    from hunter.llm.base import TIERS
    from hunter.llm.config import load_config

    try:
        cfg = load_config()
    except HunterError as exc:
        raise typer.Exit(handle_cli_error(exc, verbose=is_verbose())) from exc
    table = Table(title="Effective HunterOs configuration")
    table.add_column("key")
    table.add_column("value")
    table.add_row("agent.tier", str(getattr(cfg.agent, "tier", "basic")))
    table.add_row("agent.api_max_retries", str(getattr(cfg.agent, "api_max_retries", 3)))
    # Legacy rename notes ride on the loaded config — printed at most once
    # per command, right here (never inside resolve/complete).
    legacy_notes = tuple(getattr(cfg, "legacy_notes", ()) or ())
    if legacy_notes:
        table.add_row("legacy names", "; ".join(legacy_notes))
    for t in TIERS:
        tc = (getattr(cfg, "model_tiers", {}) or {}).get(t)
        table.add_row(f"model_tiers.{t}", str(getattr(tc, "model", "") or "(default)"))
    for name, prov in (getattr(cfg, "providers", {}) or {}).items():
        table.add_row(f"providers.{name}", f"key_env={getattr(prov, 'key_env', '') or '-'}")
    fb = getattr(cfg, "fallback_providers", []) or []
    table.add_row(
        "fallback_providers",
        ", ".join(f"{getattr(e, 'provider', '?')}/{getattr(e, 'model', '?')}" for e in fb) or "-",
    )
    b = cfg.budget
    table.add_row("budget", f"${b.max_cost_usd} / {b.max_iterations} iters / {b.wall_seconds}s")
    console.print(table)


# --- config provider sub-commands (custom / third-party brains) ----------------

provider_app = typer.Typer(help="Manage LLM providers in the config file.")
config_app.add_typer(provider_app, name="provider")
# Top-level shortcut: `hunter provider ...` === `hunter config provider ...`
# (the SAME Typer instance under a second parent — help text identical).
app.add_typer(provider_app, name="provider")


def _raw_config_or_exit(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        loaded = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (yaml.YAMLError, OSError, UnicodeDecodeError) as exc:
        err_console.print(f"[hunter.error]config error:[/hunter.error] {path} is not readable YAML: {exc}")
        raise typer.Exit(8) from exc
    return loaded if isinstance(loaded, dict) else {}


@provider_app.command("add")
def provider_add(
    name: str = typer.Argument(
        "", help="Provider name (omit it for the interactive wizard)."
    ),
    base_url: str = typer.Option(
        "", "--base-url", help="OpenAI-compatible endpoint (required for unknown names)."
    ),
    key_env: str = typer.Option("", "--key-env", help="Env var holding the API key (preferred)."),
    api_key_stdin: bool = typer.Option(
        False, "--api-key-stdin", help="Read ONE line (the key) from stdin — never argv."
    ),
    default_model: str = typer.Option(
        "", "--default-model", help="Also pin model_tiers.orchestrator.model."
    ),
    force: bool = typer.Option(False, "--force", help="Replace an existing provider block."),
) -> None:
    """Add (or with --force, replace) a provider in the config file.

    Omitting NAME opens the interactive wizard (provider pick, key capture,
    endpoint auto-detect, model auto-add, role assignment); every flagged
    invocation keeps its exact scripted semantics.
    """
    from hunter.llm.providers import PROVIDER_NAME_RE, known_provider, known_provider_names
    from hunter.llm.writing import resolve_config_target, write_config

    if not name:
        # Wizard trigger is NAME-OMISSION only — flagged paths never reach it.
        from hunter.cli.provider_add import run_provider_add_wizard

        code = run_provider_add_wizard(console=console, err_console=err_console)
        if code:
            raise typer.Exit(code)
        return

    if not PROVIDER_NAME_RE.match(name):
        err_console.print(
            f"[hunter.error]invalid provider name:[/hunter.error] {name!r} — lowercase letters/digits/'-'/'_', "
            "starting with a letter"
        )
        raise typer.Exit(2)
    known = known_provider(name)
    if not base_url and known is not None:
        base_url = known.base_url
    if not base_url and known is None:
        err_console.print(
            f"[hunter.error]missing --base-url:[/hunter.error] '{name}' is not a known provider — pass --base-url "
            "(any OpenAI-compatible endpoint), or pick a known name: "
            f"{', '.join(known_provider_names())}"
        )
        raise typer.Exit(2)

    api_key = ""
    if api_key_stdin:
        import sys

        sys.stdout.write(f"paste the API key for '{name}' (one line, input is not echoed to logs): ")
        sys.stdout.flush()
        api_key = sys.stdin.readline().rstrip("\r\n").strip()
        err_console.print(
            "[hunter.warning]note:[/hunter.warning] inline api_key written to the config file — --key-env is preferred"
        )
    if key_env and api_key:
        err_console.print(
            "[dim]note: --key-env and an inline key were both given — the env var wins at runtime[/dim]"
        )

    target = resolve_config_target()
    raw = _raw_config_or_exit(target)
    existing = (raw.get("providers") or {}).get(name)
    if isinstance(existing, dict) and existing and not force:
        err_console.print(
            f"[hunter.error]provider '{name}' already exists in {target}[/hunter.error] — pass --force to replace it"
        )
        raise typer.Exit(2)

    block: dict = {}
    if key_env:
        block["key_env"] = key_env
    elif known is not None and known.key_env and not api_key:
        block["key_env"] = known.key_env  # sane default for known keyed providers
    if api_key:
        block["api_key"] = api_key
    if base_url:
        block["base_url"] = base_url
    if not block:  # pragma: no cover — base_url is required for unknown names
        block["base_url"] = base_url
    updates: dict = {"providers": {name: block}}
    if default_model:
        updates["model_tiers"] = {"orchestrator": {"model": default_model}}
    write_config(updates, target)
    console.print(f"[hunter.success]added provider '{name}'[/hunter.success] → {target}")
    console.print("next: [bold]hunter config provider test " + name + "[/bold] · provider list")


@provider_app.command("list")
def provider_list() -> None:
    """Show providers: name / key source / base_url / default model."""
    from hunter.errors import HunterError
    from hunter.llm.config import load_config

    try:
        cfg = load_config()
    except HunterError as exc:
        raise typer.Exit(handle_cli_error(exc, verbose=is_verbose())) from exc
    if not cfg.providers:
        console.print(
            "no providers configured — add one: "
            "[bold]hunter config provider add <name> --base-url <url>[/bold]"
        )
        return
    orchestrator = cfg.model_tiers.get("orchestrator")
    table = Table(title="LLM providers")
    for col in ("name", "key source", "base_url", "default model"):
        table.add_column(col)
    for name, prov in sorted(cfg.providers.items()):
        if prov.key_env:
            key_source = f"env:{prov.key_env}"
            if not os.environ.get(prov.key_env):
                key_source += " (not set)"
        elif prov.api_key:
            key_source = "inline"
        else:
            key_source = "keyless"
        model = ""
        if orchestrator is not None and orchestrator.provider == name and orchestrator.model:
            model = orchestrator.model
        table.add_row(name, key_source, prov.base_url or "-", model or "-")
    console.print(table)


@provider_app.command("remove")
def provider_remove(
    name: str = typer.Argument(..., help="Provider name to remove."),
    force: bool = typer.Option(False, "--force", help="Remove even if tiers/fallbacks still reference it."),
) -> None:
    """Remove a provider from the config file (refuses while referenced)."""
    from hunter.llm.writing import resolve_config_target, write_config

    target = resolve_config_target()
    raw = _raw_config_or_exit(target)
    if name not in (raw.get("providers") or {}):
        err_console.print(f"[hunter.error]unknown provider:[/hunter.error] '{name}' is not in {target}")
        raise typer.Exit(1)
    referenced: list[str] = []
    for tier_name, block in sorted((raw.get("model_tiers") or {}).items()):
        if isinstance(block, dict) and block.get("provider") == name:
            referenced.append(f"model_tiers.{tier_name}.provider")
    for index, entry in enumerate(raw.get("fallback_providers") or []):
        if isinstance(entry, dict) and entry.get("provider") == name:
            referenced.append(f"fallback_providers[{index}].provider")
    if referenced and not force:
        err_console.print(
            f"[hunter.error]provider '{name}' is still referenced by:[/hunter.error] {', '.join(referenced)}\n"
            "point those tiers/fallbacks elsewhere first, or pass --force"
        )
        raise typer.Exit(2)
    write_config({"providers": {name: None}}, target)  # None deletes the block
    dangling = " (references left dangling by --force)" if referenced else ""
    console.print(f"[hunter.success]removed[/hunter.success] provider '{name}' from {target}{dangling}")


@provider_app.command("test")
def provider_test(
    name: str = typer.Argument(..., help="Provider name to ping."),
    model: str = typer.Option("", "--model", help="Model id (default: orchestrator tier / table default)."),
    timeout: int = typer.Option(15, "--timeout", help="Seconds to wait for the 1-token reply."),
) -> None:
    """Ping a provider live with a 1-token completion."""
    from hunter.errors import EXIT_AUTH, HunterError
    from hunter.llm.config import load_config, resolve_key
    from hunter.llm.ping import ping_provider
    from hunter.llm.providers import known_provider

    try:
        cfg = load_config()
    except HunterError as exc:
        raise typer.Exit(handle_cli_error(exc, verbose=is_verbose())) from exc

    prov = cfg.providers.get(name)
    known = known_provider(name)
    base_url = (prov.base_url if prov is not None else "") or (known.base_url if known else "")
    api_key = ""
    if prov is not None:
        try:
            api_key = resolve_key(name, cfg)
        except HunterError as exc:
            err_console.print(f"[hunter.error]key missing[/hunter.error] ({prov.key_env or name}) — {exc.hint}")
            raise typer.Exit(EXIT_AUTH) from exc
    elif known is not None and known.key_env:
        api_key = os.environ.get(known.key_env, "").strip()
        if not api_key:
            err_console.print(f"[hunter.error]key missing[/hunter.error] ({known.key_env}) — set it and re-run")
            raise typer.Exit(EXIT_AUTH)

    model_id = model
    if not model_id and prov is not None and cfg.model_tiers.get("orchestrator") is not None:
        orchestrator = cfg.model_tiers["orchestrator"]
        # The orchestrator model is the top default: it applies when this
        # provider owns the tier or when the tier left the provider on "auto".
        if orchestrator.provider in ("", "auto", name) and orchestrator.model:
            model_id = orchestrator.model
    if not model_id and known is not None:
        model_id = known.default_model
    if not model_id:
        err_console.print(f"[hunter.error]no model to test:[/hunter.error] pass --model <model-id> for '{name}'")
        raise typer.Exit(2)

    try:
        result = ping_provider(
            name, model_id, base_url, api_key, timeout,
            endpoint=(prov.endpoint if prov is not None else ""),
        )
    except HunterError as exc:
        raise typer.Exit(handle_cli_error(exc, verbose=is_verbose())) from exc
    if result.ok:
        console.print(f"{name}: [hunter.success]{result.message}[/hunter.success]")
        raise typer.Exit(0)
    err_console.print(result.message)
    raise typer.Exit(result.exit_code or 1)


# --------------------------------------------------------------------- verify ---

@app.command()
def verify(
    run_id: str | None = typer.Option(
        None, "--run", help="Verify one run's subchain (default: whole ledger)."
    ),
    state: Path | None = typer.Option(None, "--state", help="State directory."),
) -> None:
    """Recompute the ledger hash chain — the tamper check behind every report."""
    ledger = _open_ledger(state)
    try:
        # A verification of a run that does not exist must FAIL, not report a
        # vacuous "chain OK — 0 events verified" (a security tool never
        # claims success over nothing).
        if run_id is not None and not any(r["run_id"] == run_id for r in ledger.runs()):
            err_console.print(f"[hunter.error]unknown run:[/hunter.error] {run_id}")
            raise typer.Exit(1)
        result = ledger.verify_chain(run_id)
    except sqlite3.DatabaseError as exc:
        raise _ledger_guard(exc) from exc
    except OSError as exc:
        err_console.print(f"[hunter.error]state error:[/hunter.error] {type(exc).__name__}: {exc}")
        raise typer.Exit(1) from exc
    finally:
        ledger.close()
    if result.ok:
        console.print(f"[hunter.success]chain OK[/hunter.success] — {result.checked} events verified.")
        raise typer.Exit(0)
    console.print(f"[hunter.error]CHAIN BROKEN[/hunter.error] at seq {result.broken_at_seq}")
    for line in result.details[:5]:
        console.print(f"  - {line}")
    raise typer.Exit(7)


def main() -> None:
    import click
    from typer.main import get_command

    from hunter.cli.handle import run_app

    # Non-standalone: the backstop (handle.py) owns interrupts and escapes;
    # argument errors keep typer's own rendering and exit codes.
    # ``get_command`` is annotated as the vendored ``typer._click`` Command;
    # at runtime it IS a ``click.core.Command`` (that is why ``run_app`` can
    # call ``.main`` on it), so the cast is exact, not a lie.
    run_app(cast("click.Command", get_command(app)))


# --------------------------------------------------------------------- daemon ---
# The daemon CLI (M8 F2) lives in cli/daemon.py and registers the `daemon`
# sub-app plus the top-level start/stop/status aliases on THIS app. The
# import sits at the bottom because it needs the fully-built app object.
from hunter._daemon_shim import register_daemon_commands  # noqa: E402

register_daemon_commands(app)


# --------------------------------------------------------------------- cron ---
# R2-A: persisted cron jobs under <state>/cron/*.json + hunt cron verbs.
# `hunter cron list/add/rm/tick` (and `hunter hunt cron` via the hunt verb
# seam below) normalize targets and enforce finite budgets.

cron_app = typer.Typer(help="Scheduled hunts (persisted cron jobs).")
app.add_typer(cron_app, name="cron")

session_app = typer.Typer(help="Hunt sessions (one daemon per session, resumable).")
app.add_typer(session_app, name="session")


@session_app.command("list")
def session_list_cmd(
    state: Path | None = typer.Option(None, "--state", help="State directory."),
    all_sessions: bool = typer.Option(False, "--all", help="Include closed sessions."),
    json_out: bool = typer.Option(False, "--json", help="Machine-readable JSON."),
) -> None:
    """List hunt sessions (active by default)."""
    import json as _json

    from hunter.session import list_sessions

    records = list_sessions(state_dir=state, include_closed=all_sessions)
    if json_out:
        typer.echo(_json.dumps([r.as_dict() for r in records], indent=2))
        return
    if not records:
        typer.echo("no sessions — `hunter hunt <target>` starts one")
        return
    for r in records:
        age = "closed" if r.status == "closed" else "active"
        typer.echo(f"{r.id:24s} {age:8s} {r.engine:14s} {r.target}")


@session_app.command("close")
def session_close_cmd(
    session_id: str = typer.Argument(..., help="Session id to close."),
    state: Path | None = typer.Option(None, "--state", help="State directory."),
    json_out: bool = typer.Option(False, "--json", help="Machine-readable JSON."),
) -> None:
    """Close a session: stop its daemon, free RAM and disk, keep the value.

    Findings, PoCs, reports, and curated skills survive. The queue, daemon
    runtime state, and ledger WAL sidecars are discarded.
    """
    import json as _json

    from hunter.session import SessionNotFound, close_session

    try:
        result = close_session(session_id, state_dir=state)
    except SessionNotFound as exc:
        err_console.print(f"[hunter.error]BLOCKED:[/hunter.error] {exc}")
        raise typer.Exit(3) from exc
    if json_out:
        typer.echo(_json.dumps(result, indent=2))
        return
    typer.echo(f"session {session_id} closed")
    typer.echo(f"  daemon stopped: {result['daemon_stopped']}")
    typer.echo(f"  kept:     {', '.join(result['kept']) or '(nothing)'}")
    typer.echo(f"  discarded: {', '.join(result['discarded']) or '(nothing)'}")


@session_app.command("resume")
def session_resume_cmd(
    session_id: str = typer.Argument(..., help="Session id to resume."),
    state: Path | None = typer.Option(None, "--state", help="State directory."),
    json_out: bool = typer.Option(False, "--json", help="Machine-readable JSON."),
) -> None:
    """Resume a closed session — findings, PoCs, and skills are still there."""
    import json as _json

    from hunter.session import SessionNotFound, resume_session

    try:
        record = resume_session(session_id, state_dir=state)
    except SessionNotFound as exc:
        err_console.print(f"[hunter.error]BLOCKED:[/hunter.error] {exc}")
        raise typer.Exit(3) from exc
    if json_out:
        typer.echo(_json.dumps(record.as_dict(), indent=2))
        return
    typer.echo(f"session {session_id} resumed — target {record.target} ({record.engine})")
    typer.echo(f"  state: {record.state_dir}")

promote_app = typer.Typer(
    help="Promote proven-live critical/high findings into reusable skills and tools.",
)
app.add_typer(promote_app, name="promote")
from hunter.cli.promote import register_promote_commands  # noqa: E402

register_promote_commands(promote_app)

from hunter.cli.gc import register_gc_command  # noqa: E402

register_gc_command(app)


def _promote_state(state: Path | None = None) -> Path:
    from hunter.home import state_dir as _resolve

    return _resolve(state)


# backward-compat alias for existing cron commands that call ``_cron_state``.
_cron_state = _promote_state


@cron_app.command("list")
def cron_list(
    state: Path | None = typer.Option(None, "--state", help="State directory."),
    json_out: bool = typer.Option(False, "--json", help="Machine-readable JSON."),
) -> None:
    """List persisted cron jobs under <state>/cron."""
    import json as _json

    from hunter.cron import scheduler as _cron

    jobs = _cron.list_jobs(str(_cron_state(state)))
    if json_out:
        typer.echo(_json.dumps(jobs, indent=2))
        return
    if not jobs:
        typer.echo("no cron jobs — `hunter cron add --id <id> --target <url>` to schedule one")
        return
    for job in jobs:
        typer.echo(f"{job.get('id')} slot={job.get('slot', '')} target={job.get('target', '')}")


@cron_app.command("add")
def cron_add(
    job_id: str = typer.Option("", "--id", help="Job id (required)."),
    target: str = typer.Option("", "--target", help="Hunt target URL."),
    slot: str = typer.Option("", "--slot", help="Cron slot label."),
    time_text: str | None = typer.Option(None, "--time", help="Max wall time [Nh][Nm][Ns]."),
    min_time_text: str | None = typer.Option(None, "--min-time", help="Min wall time floor."),
    budget_text: str | None = typer.Option(None, "--budget", help="Max budget USD (finite)."),
    state: Path | None = typer.Option(None, "--state", help="State directory."),
) -> None:
    """Persist one cron job (normalize target + finite budgets)."""
    import math as _math

    from hunter.cron import scheduler as _cron
    from hunter.hunt import normalize_hunt_target

    job_id = (job_id or "").strip()
    if not job_id:
        err_console.print("[hunter.error]BLOCKED:[/hunter.error] --id is required")
        raise typer.Exit(2)
    normalized_target = ""
    if target:
        normalized, kind = normalize_hunt_target(target)
        if kind == "invalid" or normalized != target.strip():
            err_console.print(f"[hunter.error]BLOCKED:[/hunter.error] invalid hunt target: {target!r}")
            raise typer.Exit(3)
        normalized_target = normalized
    max_wall: float | None = None
    min_wall: float | None = None
    max_cost: float | None = None
    if time_text is not None:
        from hunter._daemon_shim import _parse_duration_or_exit as _parse

        max_wall = _parse(time_text, option="--time")
    if min_time_text is not None:
        from hunter._daemon_shim import _parse_duration_or_exit as _parse2

        min_wall = _parse2(min_time_text, option="--min-time")
    if budget_text is not None:
        try:
            max_cost = float(budget_text)
            if not _math.isfinite(max_cost) or max_cost < 0:
                raise ValueError
        except (TypeError, ValueError) as exc:
            err_console.print(
                "[hunter.error]config error:[/hunter.error] --budget must be a finite non-negative USD value"
            )
            raise typer.Exit(8) from exc
    for value, name in ((max_wall, "--time"), (min_wall, "--min-time"), (max_cost, "--budget")):
        if value is not None and (not _math.isfinite(float(value)) or float(value) < 0):
            err_console.print(
                f"[hunter.error]config error:[/hunter.error] {name} must be finite and non-negative"
            )
            raise typer.Exit(8)
    job: dict[str, Any] = {"id": job_id, "slot": slot or "", "target": normalized_target}
    if max_wall is not None:
        job["max_wall_seconds"] = float(max_wall)
    if min_wall is not None:
        job["min_wall_seconds"] = float(min_wall)
    if max_cost is not None:
        job["max_cost_usd"] = float(max_cost)
    try:
        _cron.add_job(str(_cron_state(state)), job)
    except ValueError as exc:
        err_console.print(f"[hunter.error]BLOCKED:[/hunter.error] {exc}")
        raise typer.Exit(2) from exc
    typer.echo(f"cron job {job_id} saved")


def _cron_remove_impl(job_id: str, state: Path | None) -> int:
    from hunter.cron import scheduler as _cron

    if not (job_id or "").strip():
        err_console.print("[hunter.error]BLOCKED:[/hunter.error] job id is required")
        return 2
    ok = _cron.remove_job(str(_cron_state(state)), job_id.strip())
    if not ok:
        err_console.print(f"[hunter.error]unknown job:[/hunter.error] {job_id}")
        return 1
    typer.echo(f"cron job {job_id} removed")
    return 0


@cron_app.command("rm")
def cron_rm(
    job_id: str = typer.Argument("", help="Job id to remove."),
    state: Path | None = typer.Option(None, "--state", help="State directory."),
) -> None:
    """Remove one persisted cron job."""
    raise typer.Exit(_cron_remove_impl(job_id, state))


@cron_app.command("remove")
def cron_remove(
    job_id: str = typer.Argument("", help="Job id to remove."),
    state: Path | None = typer.Option(None, "--state", help="State directory."),
) -> None:
    """Alias for `cron rm`."""
    raise typer.Exit(_cron_remove_impl(job_id, state))


@cron_app.command("tick")
def cron_tick(
    state: Path | None = typer.Option(None, "--state", help="State directory."),
    once: bool = typer.Option(True, "--once/--loop", help="Single tick (default) or loop."),
    dry_run: bool = typer.Option(False, "--dry-run", help="List what would fire without executing."),
) -> None:
    """Fire due cron jobs (advance-first, delivery before teardown, ledger row)."""
    from hunter.cron import scheduler as _cron

    resolved = str(_cron_state(state))
    if dry_run:
        jobs = _cron.list_jobs(resolved)
        if not jobs:
            typer.echo("dry-run: no persisted jobs (default job would fire)")
        else:
            for job in jobs:
                typer.echo(f"dry-run: would fire {job.get('id')}")
        return
    if once:
        def _dispatch(job: Any) -> Any:
            return _cron.run_one_job(
                resolved,
                job if isinstance(job, dict) else {"id": str(job)},
                run_agent=lambda j: f"cron:{j.get('id') if isinstance(j, dict) else j}",
                deliver=lambda result: typer.echo(f"delivered: {result}"),
                teardown=lambda: None,
                heartbeat=lambda j: None,
            )

        result = _cron.tick(resolved, dispatch=_dispatch)
        typer.echo(f"tick: {result}")
        return
    # --loop (not used in tests): single tick today, loop is future work.
    result = _cron.tick(resolved, dispatch=lambda job: None)
    typer.echo(f"tick: {result}")


if __name__ == "__main__":
    main()
