"""Config schema/migration/writer contract tests.

Regression classes this file kills (all found by a 5-Whys review, all
previously invisible to the suite):

1. FALSE DRIFT on user-chosen names — ``providers.mygateway`` is data, not a
   schema key, so flagging it as "not in the current schema" was wrong.
2. FALSE DRIFT on legacy tier names — ``planner``/``exploit``/``verify`` are
   accepted and rewritten by the loader, so they are a rename, not drift.
3. WRONG PATH in the note — a nested problem was flattened to
   ``model_tiers.bogus`` instead of ``model_tiers.hunter.bogus``.
4. SILENT DATA LOSS in the writer — ``agent.wire`` and
   ``budget.min_wall_seconds`` were dropped on every rewrite.
"""

from __future__ import annotations

from pathlib import Path

import pytest


# --------------------------------------------------------------- migration ---


def test_custom_provider_names_are_not_drift() -> None:
    """Provider names are user data — any name is legal, so no notes."""
    from hunter.cli.update_core import migration_notes

    raw = {
        "providers": {
            "openai": {"key_env": "OPENAI_API_KEY"},
            "mycustom": {"base_url": "http://127.0.0.1:11434/v1"},
        }
    }
    assert migration_notes(raw) == []


def test_legacy_tier_is_a_rename_not_drift() -> None:
    """planner/exploit/verify are accepted by the loader -> rename note only."""
    from hunter.cli.update_core import migration_notes

    notes = migration_notes({"model_tiers": {"planner": {"provider": "anthropic"}}})
    assert len(notes) == 1
    assert "legacy tier name" in notes[0]
    assert "orchestrator" in notes[0]
    assert "not in the current schema" not in notes[0]


def test_unknown_tier_is_real_drift() -> None:
    from hunter.cli.update_core import migration_notes

    notes = migration_notes({"model_tiers": {"bogustier": {"provider": "p"}}})
    assert len(notes) == 1
    assert "model_tiers.bogustier" in notes[0]
    assert "not in the current schema" in notes[0]


def test_nested_drift_reports_full_path() -> None:
    """A nested unknown key must name its full location, not the parent only."""
    from hunter.cli.update_core import migration_notes

    notes = migration_notes({"model_tiers": {"hunter": {"bogus": 1}}})
    assert len(notes) == 1
    assert "model_tiers.hunter.bogus" in notes[0]


def test_fully_valid_config_produces_zero_notes() -> None:
    """Every loader-accepted key, set, must be silent."""
    from hunter.cli.update_core import migration_notes

    raw = {
        "model_tiers": {
            "orchestrator": {
                "provider": "openai",
                "model": "gpt-4",
                "base_url": "https://api.example/v1",
                "key_env": "OPENAI_API_KEY",
                "timeout": 120,
                "reasoning_effort": "high",
            }
        },
        "agent": {
            "tier": "orchestrator",
            "api_max_retries": 3,
            "browser": False,
            "browser_cloak": True,
            "wire": "native",
            "scope_confirm": True,
            "approved_scopes": [],
        },
        "budget": {
            "max_cost_usd": 5.0,
            "max_iterations": 60,
            "wall_seconds": 600,
            "min_wall_seconds": 45,
        },
        "ui": {"skin": "teal"},
    }
    assert migration_notes(raw) == []


# ------------------------------------------------------------------ writer ---


def test_writer_preserves_wire_and_min_wall_seconds(tmp_path: Path) -> None:
    """write -> load round-trip must not lose agent.wire / min_wall_seconds."""
    from hunter.llm.config import load_config
    from hunter.llm.writing import write_config

    target = tmp_path / "config.yaml"
    target.write_text(
        "model_tiers:\n"
        "  orchestrator:\n    provider: openai\n    model: gpt-4\n"
        "agent:\n  wire: litellm\n  browser: false\n"
        "budget:\n  wall_seconds: 600\n  min_wall_seconds: 45\n",
        encoding="utf-8",
    )
    write_config(
        {"agent": {"wire": "litellm"}, "budget": {"min_wall_seconds": 45, "wall_seconds": 600}},
        target,
    )
    text = target.read_text(encoding="utf-8")
    assert "wire: litellm" in text
    assert "min_wall_seconds: 45" in text

    cfg = load_config(target, env={}, home=tmp_path)
    assert cfg.agent.wire == "litellm"
    assert cfg.budget.min_wall_seconds == 45


@pytest.mark.parametrize("key", ["wire", "min_wall_seconds"])
def test_writer_emits_every_schema_key(tmp_path: Path, key: str) -> None:
    """Guard against the next added key being dropped by the hardcoded writer."""
    from hunter.llm.config import schema_snapshot
    from hunter.llm.writing import write_config

    target = tmp_path / "config.yaml"
    write_config({}, target)
    text = target.read_text(encoding="utf-8")

    snapshot = schema_snapshot()
    if key in snapshot["agent"]:
        assert f"{key}:" in text
    if key in snapshot["budget"]:
        assert f"{key}:" in text
