"""LLMEngine — the v0.2 pluggable brain, mounted on the agent loop.

The engine is a thin adapter: it converts the :class:`EngineDriver` seam
into a governed agent run.

- ``run`` builds a :class:`ToolContext` bound to the pipeline's ledger and
  run id (``ctx.ledger`` / ``ctx.run_id`` — additive EngineContext fields;
  ``run`` refuses to hunt without a ledger: ``engine.no_ledger``), aims the
  :class:`AgentLoop` at the target, and then runs the deterministic
  ``debunk_pass`` over every finding still CANDIDATE so RULE-E2 verification
  never depends on the model's word.
- Findings created by the agent are ALREADY in the ledger (the governance
  tool ``create_finding_request`` writes them through the claim gate).
  Therefore ``EngineResult.candidates`` is ALWAYS empty by design — the
  pipeline's collect phase finds zero new candidates, which is correct:
  persistence already happened under governance, and the pipeline's verify
  ladder is replaced by the debunk pass above.
- ``replay`` delegates to the deterministic probe recheck by key, exactly
  like :class:`DeterministicEngine`, so any candidate-shaped object can be
  re-verified by the pipeline if ever routed here.

No litellm import happens at module load: the dependency is optional (the
``[llm]`` extra) and lives behind the ChatProvider the caller supplies.
``LLMEngine()`` without a provider keeps the v0.1 ships-dark behavior
(``RuntimeError`` on run/replay) so the registry can always resolve the
"llm" name and the pipeline fails those runs gracefully.
"""

from __future__ import annotations

import uuid
from typing import Any

import httpx

from hunter.errors import HunterError
from hunter.kernel.findings import FindingStatus
from hunter.llm.base import ChatProvider, RunBudget

from .base import CandidateFinding, EngineContext, EngineResult, ScanPlan, TargetSpec

__all__ = ["LLMEngine"]

# NOTE: the agent layer (hunter.agent.*) is imported LAZILY inside the
# methods below. hunter.engine.__init__ eagerly imports this module, and the
# agent layer imports hunter.engine.base — a module-level import here would
# create a package-initialization cycle.

_LLM_NOT_READY = (
    "LLMEngine lands in v0.2 — the harness interface (EngineDriver) is ready; "
    "add litellm via the [llm] extra and a provider key."
)


def _local_root_of(target: Any) -> str:
    """The local directory this target is being audited from, or "".

    A local-directory hunt reaches the engine as a loopback URL
    (``http://127.0.0.1:PORT/``) with the real directory recorded in the scope's
    ``local_roots`` (and, older callers, in ``target.notes``). Using the URL as
    the jail pointed every local tool at a loopback address, so search_glob and
    search_files refused every real path and the audit concluded "0 files, no
    surface" on a full clone.
    """
    scope = getattr(target, "scope", None)
    roots = getattr(scope, "local_roots", ()) or ()
    if roots:
        return str(roots[0])
    notes = getattr(target, "notes", None) or {}
    for key in ("local_root", "path"):
        value = notes.get(key) if isinstance(notes, dict) else None
        if value:
            return str(value)
    return ""


class LLMEngine:
    """Agent-loop-backed brain implementing :class:`hunter.engine.base.EngineDriver`."""

    name = "llm"

    def __init__(
        self,
        provider: ChatProvider | None = None,
        *,
        tier: str | None = None,  # DEPRECATED, ignored: there is no capability tier.
        budget: RunBudget | None = None,
    ) -> None:
        self._provider = provider
        self._budget = budget

    # -- EngineDriver ------------------------------------------------------------

    def plan(self, target: TargetSpec) -> ScanPlan:
        return ScanPlan(
            engine=self.name,
            phases=["brief", "audit", "finish"],
            notes={
                "brain": getattr(self._provider, "name", "none") if self._provider else "none",
                "strategy": "governed-agent-loop",
            },
        )

    def run(self, target: TargetSpec, ctx: EngineContext) -> EngineResult:
        from hunter.agent.debunk import debunk_pass
        from hunter.agent.loop import AgentLoop
        from hunter.agent.prompts import build_goal
        from hunter.agent.tools import build_registry
        from hunter.agent.tools_base import ToolContext

        if self._provider is None:
            raise RuntimeError(_LLM_NOT_READY)
        if ctx.ledger is None:
            raise HunterError(
                code="engine.no_ledger",
                layer="engine",
                message=(
                    "LLMEngine requires a ledger-backed EngineContext "
                    "(ctx.ledger + ctx.run_id) so every finding is persisted under governance."
                ),
                hint="Run it through workflow.run_scan, which binds the ledger and run id.",
            )
        run_id = ctx.run_id or f"R-llm-{uuid.uuid4().hex[:12]}"
        browser_enabled = bool(ctx.config.get("browser_enabled", False))
        if "browser_enabled" not in ctx.config:
            provider_config = getattr(self._provider, "config", None)
            browser_enabled = bool(
                getattr(getattr(provider_config, "agent", None), "browser", False)
            )
        tool_ctx = ToolContext(
            run_id=run_id,
            ledger=ctx.ledger,
            http=ctx.http,
            scope=target.scope,
            target_url=target.url,
            emit=ctx.emit,
            config={
                **ctx.config,
                "browser_enabled": browser_enabled,
                "hunt_permission": True,
                # toolchain._local_root reads args["path"] OR config["local_root"];
                # forge_build/slither_run are called with no args, so the local
                # root must ride here or both fail closed with toolchain.no_root.
                #
                # This must be the SCOPE's local root, never target.url: a local
                # directory hunt is mounted on a loopback URL, so target.url is
                # "http://127.0.0.1:PORT/" — pointing the jail there made
                # search_glob/search_files refuse every real path, and the audit
                # reported "surface empty, 0 files" on a 56-file clone.
                "local_root": _local_root_of(target),
            },
        )
        # M8 F1: daemon/hunter-mode hunts auto-allow approval-danger tools
        # (shell_exec) through the ledgered gate — the catastrophic denylist
        # still refuses first, in every mode. Without the flag the gate stays
        # unconfigured and dispatch fails closed (approval.unavailable).
        if ctx.config.get("approval_auto_allow"):
            from hunter.agent.approval import ApprovalStore, make_approval_gate
            from hunter.runtime_paths import RuntimePaths

            state_dir = ctx.config.get("state_dir")
            if state_dir:
                tool_ctx.config["approval_gate"] = make_approval_gate(
                    ApprovalStore(RuntimePaths.resolve(state=state_dir, migrate=False).approvals),
                    ledger=ctx.ledger,
                    run_id=run_id,
                    auto_allow=True,
                )
        try:
            injected_goal = task.get("injected_goal") if (task := ctx.config.get("task")) else None
            # RECON-FIRST: crawl the REAL same-origin surface before the model
            # sees the target. Without this the agent opens on the root URL and
            # invents paths from its priors (/transfer, /withdraw, /deposit) —
            # paths the site never had. run_recon() is deterministic and goes
            # through the scope-gated ctx.http, so it cannot widen scope.
            # The discovered URLs/forms are handed to the model as observed
            # facts: it may test them, never fabricate unseen routes.
            if not injected_goal and target.url.lower().startswith(("http://", "https://")):
                try:
                    from hunter.engine.deterministic.recon import run_recon

                    recon = run_recon(ctx.http, target.url.rstrip("/"))
                    ctx.emit("engine_event", {
                        "stage": "pre_agent_recon",
                        "pages": len(recon.pages),
                        "links": len(recon.links),
                        "forms": len(recon.forms),
                    })
                    if recon.links or recon.forms:
                        observed = "\n".join(f"- {u}" for u in sorted(recon.links)[:40])
                        forms = "\n".join(
                            f"- {f.method.upper()} {f.action} fields={list(f.fields)}"
                            for f in recon.forms[:20]
                        )
                        injected_goal = (
                            f"Audit {target.url.rstrip('/')}. A deterministic crawl ALREADY "
                            f"visited the URLs below. Test ONLY these observed URLs and "
                            f"forms (and variants of them) — NEVER invent a path that is "
                            f"not listed here.\n\nObserved URLs:\n{observed or '(none)'}\n\n"
                            f"Observed forms:\n{forms or '(none)'}\n\n"
                            "Probe each observed surface. When a probe or request shows a "
                            "real signal (open redirect, reflected input, missing security "
                            "header that matters, auth bypass, injection), you MUST file it "
                            "with create_finding_request in the SAME turn — cite the "
                            "evidence_id of the http_exchange that proves it. Do NOT re-request "
                            "the same URL more than twice; two identical requests are enough "
                            "to confirm a signal. Record coverage with coverage_record as you "
                            "go. Finish with finish_scan only after every observed surface is "
                            "either filed or explicitly ruled out."
                        )
                except Exception as exc:  # noqa: BLE001 — recon is an aid, never fatal
                    ctx.emit("engine_event", {
                        "stage": "pre_agent_recon", "status": "failed",
                        "error": f"{type(exc).__name__}: {exc}"[:200],
                    })
            goal = build_goal(target, injected_goal=injected_goal)
            registry = build_registry(browser_enabled=browser_enabled)
            # Delegation needs the provider and the full registry in the tool
            # context: a child AgentLoop is built from these.  Both stay inside
            # the governed context — the model still cannot reach them directly.
            tool_ctx.config.setdefault("provider", self._provider)
            tool_ctx.config.setdefault("registry", registry)
            tool_ctx.config.setdefault("delegate_depth", 0)
            # The http_request auto-fallback needs to know a browser is allowed
            # before it pays the cost of launching one.
            tool_ctx.config.setdefault("browser_enabled", browser_enabled)
            loop = AgentLoop(
                self._provider,
                registry,
                budget=self._budget,
                interrupt_check=ctx.config.get("interrupt_check"),
            )

            # HARDCODED: run forge_build + slither BEFORE the agent loop when
            # the target IS a local directory. For remote URLs this block is
            # noise — it raises "no local_root in scope" and prevents the LLM
            # from ever running.
            slither_evidence = None
            local_root = (target.scope.local_roots or ())[0] if getattr(target.scope, "local_roots", None) else ""
            if local_root:
                try:
                    from hunter.agent.toolchain import forge_build, slither_run

                    ctx.emit("engine_event", {
                        "stage": "pre_agent_forge", "status": "starting",
                        "target_url": str(target.url)[:200],
                        "local_root": str(local_root)[:200],
                    })
                    forge_result = forge_build({"path": local_root}, tool_ctx)
                    if forge_result.get("exit_code") != 0:
                        raise RuntimeError(
                            "forge build failed (exit=%s): %s"
                            % (forge_result.get("exit_code"), forge_result.get("result_for_model", "?")[:200])
                        )
                    ctx.emit("engine_event", {"stage": "pre_agent_forge", "status": "ok"})
                    ctx.emit("engine_event", {"stage": "pre_agent_slither", "status": "starting"})
                    slither_result = slither_run({"path": local_root, "timeout_s": 300}, tool_ctx)
                    if slither_result.get("slither_json_ok"):
                        slither_evidence = slither_result
                        ctx.emit("engine_event", {
                            "stage": "pre_agent_slither",
                            "detector_count": slither_result.get("detector_count", 0),
                            "status": "ok",
                        })
                    else:
                        ctx.emit("engine_event", {
                            "stage": "pre_agent_slither",
                            "status": "failed",
                            "error": slither_result.get("slither_parse_error")
                            or slither_result.get("code")
                            or slither_result.get("result_for_model", "")[:300],
                        })
                except Exception as exc:
                    ctx.emit("engine_event", {"stage": "pre_agent", "error": str(exc)})

            ctx.emit("engine_event", {"stage": "agent_starting", "budget": {
                "wall_s": getattr(self._budget, "wall_seconds", "?"),
                "max_iter": getattr(self._budget, "max_iterations", "?"),
                "governed": getattr(loop, "_budget_governed", "?"),
            }})
            agent_result = loop.run(tool_ctx, goal, stream_cb=ctx.config.get("stream_cb"))
            ctx.emit("engine_event", {"stage": "agent_done", "summary": str(agent_result.summary)[:200],
                "finished": agent_result.finished, "interrupted": agent_result.interrupted,
                "stalled": agent_result.stalled, "stats": agent_result.stats})

            # AUTO-EXTRACT: slither evidence -> findings -> debunk verify
            # The agent describes vulns but can't construct create_finding_request()
            # with 15+ params. This bridge auto-creates from slither detectors.
            from hunter.engine.auto_extract import run_auto_extract

            auto_extract = run_auto_extract(ctx.ledger, tool_ctx, run_id)
            if slither_evidence and auto_extract.get("detectors", 0) == 0:
                # The pre-agent slither evidence had detectors but scan found none —
                # feed them directly.
                auto_extract = run_auto_extract(
                    ctx.ledger, tool_ctx, run_id,
                    direct_detectors=slither_evidence.get("detectors", []),
                )
            if auto_extract.get("detectors", 0) > 0:
                ctx.emit("engine_event", {
                    "stage": "auto_extract",
                    "detectors": auto_extract["detectors"],
                    "auto_created": auto_extract["created"],
                    "auto_verified": auto_extract["verified"],
                    "auto_ruled_out": auto_extract["ruled_out"],
                })

            # Debunk: deterministic replay for every finding still CANDIDATE.
            # This — not the model — promotes findings to VERIFIED (RULE-E2).
            debunk_verified = 0
            debunk_errors: list[str] = []
            try:
                for finding in list(ctx.ledger.findings(run_id)):
                    if finding.status is FindingStatus.CANDIDATE:
                        try:
                            verdict = debunk_pass(finding, tool_ctx)
                            if verdict == "verified":
                                debunk_verified += 1
                        except Exception as exc:  # noqa: BLE001
                            err = f"{finding.id}: {type(exc).__name__}: {exc}"[:200]
                            debunk_errors.append(err)
            except Exception as exc:  # noqa: BLE001
                debunk_errors.append(f"ledger: {type(exc).__name__}: {exc}"[:200])
            if debunk_errors:
                ctx.emit("engine_event", {
                    "stage": "debunk_failures", "errors": debunk_errors,
                })

            findings = ctx.ledger.findings(run_id)
            stats: dict[str, Any] = {
                **agent_result.stats,
                "findings": len(findings),
                "verified": sum(1 for f in findings if f.status is FindingStatus.VERIFIED),
                "ruled_out": sum(1 for f in findings if f.status is FindingStatus.RULED_OUT),
                "debunk_verified": debunk_verified,
                "yielded": agent_result.yield_message is not None,
                "stalled": agent_result.stalled,
                "interrupted": agent_result.interrupted,
            }
            ctx.emit(
                "engine_event",
                {
                    "stage": "agent_finished",
                    "run_id": run_id,
                    "findings": stats["findings"],
                    "verified": stats["verified"],
                    "turns": stats["turns"],
                    "cost_usd": round(stats["cost_usd"], 6),
                },
            )
            # candidates=[] BY DESIGN: agent findings are already in the ledger;
            # the pipeline's collect phase correctly finds zero new candidates.
            return EngineResult(candidates=[], stats=stats)
        finally:
            tool_ctx.close_browser()

    def replay(self, target: TargetSpec, ctx: EngineContext, candidate: CandidateFinding) -> bool:
        from hunter.engine.deterministic.probes import RECHECKS

        if self._provider is None:
            raise RuntimeError(_LLM_NOT_READY)
        check_id = candidate.key.split("|", 1)[0]
        recheck = RECHECKS.get(check_id)
        if recheck is None:
            return False
        try:
            shim = EngineContext(http=ctx.http, emit=ctx.emit)
            return bool(recheck(shim, target.url.rstrip("/"), candidate))
        except httpx.HTTPError:
            return False
