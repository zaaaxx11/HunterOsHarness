"""ChatPane (TUI chat shell) tests — arrow keys, footer, slash /quit exit.

Regression: /quit previously ran in the ChatEngine but the TUI never closed;
arrow keys and footer hints were absent. This pins the fix.
"""

from __future__ import annotations

import pytest

try:
    from textual.app import App, ComposeResult
    from textual.widgets import Footer, Input

    from hunter.tui.chat_pane import ChatPane

    HAS_TEXTUAL = True
except ImportError:  # pragma: no cover
    HAS_TEXTUAL = False

pytestmark = pytest.mark.skipif(not HAS_TEXTUAL, reason="textual not available")


@pytest.fixture()
def anyio_backend() -> str:
    return "asyncio"


class _Host(App[None]):
    """Minimal host mounting a ChatPane so app.exit() is observable."""

    def __init__(self) -> None:
        super().__init__()
        self.exited = False

    def compose(self) -> ComposeResult:
        yield ChatPane(id="pane")

    def on_exit(self) -> None:
        self.exited = True


@pytest.mark.anyio
async def test_chat_pane_has_footer_and_history_bindings() -> None:
    """ChatPane renders a Footer and registers arrow/esc/ctrl-c bindings."""
    app = _Host()
    async with app.run_test() as pilot:
        pane = app.query_one("#pane", ChatPane)
        assert any(isinstance(w, Footer) for w in pane.walk_children())
        names = {b.action for b in pane.BINDINGS}
        assert {"history_prev", "history_next", "clear_input", "quit_chat"} <= names
        await pilot.pause()


@pytest.mark.anyio
async def test_chat_pane_arrow_up_down_history() -> None:
    """↑/↓ recall submitted lines (Claude Code style)."""
    app = _Host()
    async with app.run_test():
        pane = app.query_one("#pane", ChatPane)
        pane._history = ["first", "second"]
        pane._history_pos = 2
        inp = app.query_one("#chat-input", Input)

        pane.action_history_prev()
        assert inp.value == "second"
        pane.action_history_prev()
        assert inp.value == "first"
        pane.action_history_next()
        assert inp.value == "second"
        pane.action_history_next()
        assert inp.value == ""


@pytest.mark.anyio
async def test_chat_pane_esc_clears_input() -> None:
    app = _Host()
    async with app.run_test():
        pane = app.query_one("#pane", ChatPane)
        inp = app.query_one("#chat-input", Input)
        inp.value = "draft"
        pane.action_clear_input()
        assert inp.value == ""


@pytest.mark.anyio
async def test_chat_pane_quit_action_exits_app() -> None:
    """Ctrl-C / quit action exits the host app."""
    app = _Host()
    async with app.run_test() as pilot:
        pane = app.query_one("#pane", ChatPane)
        pane.action_quit_chat()
        await pilot.pause()
        assert app.exited is True or app._exit
