"""Chat pane — embed HunterOs ChatEngine inside a Textual widget.

Yields a :class:`ChatPane` that plugs the full conversational REPL
(``hunter.chat.repl.ChatEngine``) into a Textual ``RichLog`` area with
an ``Input`` bar at the bottom. Every turn is asynchronous; the TUI
stays responsive. /scan and /audit create ledger runs; everything else
is a chat turn.
"""

from __future__ import annotations

import asyncio
import contextlib
from pathlib import Path
from typing import Any

from rich.text import Text
from textual import work
from textual.binding import Binding
from textual.containers import Vertical
from textual.widgets import Footer, Input, RichLog


class ChatPane(Vertical, can_focus=True):
    """A single chat surface wrapping the ChatEngine."""

    BINDINGS = [
        Binding("up", "history_prev", "↑ history", show=False),
        Binding("down", "history_next", "↓ history", show=False),
        Binding("escape", "clear_input", "Esc clear", show=False),
        Binding("ctrl+c", "quit_chat", "Ctrl-C quit", show=False),
    ]

    def __init__(
        self,
        *,
        state_dir: str | Path | None = None,
        provider_name: str = "",
        session_name: str = "tui-chat",
        **kwargs: Any,
    ) -> None:
        super().__init__(**kwargs)
        self._state_dir = str(Path(state_dir or "~/.hunter").expanduser())
        self._provider_name = provider_name
        self._session_name = session_name
        self._engine: Any = None
        self._history: list[str] = []
        self._history_pos: int = 0

    def compose(self) -> Any:
        yield RichLog(
            id="chat-log",
            markup=True,
            highlight=True,
            wrap=True,
            max_lines=5000,
            auto_scroll=True,
        )
        yield Input(
            placeholder="Chat with HunterOs…  (/help commands · /quit exit · ↑↓ history)",
            id="chat-input",
        )
        yield Footer()

    def on_mount(self) -> None:
        log = self.query_one("#chat-log", RichLog)
        try:
            self._init_engine()
        except Exception as exc:  # noqa: BLE001 — surface it, never hide it
            log.write(
                Text(
                    f"Chat engine failed to start: {type(exc).__name__}: {exc}",
                    style="bold red",
                )
            )
        else:
            log.write(
                Text(
                    "HunterOs Chat — /help commands · /quit exit · ↑↓ history",
                    style="dim italic",
                )
            )
        self.query_one("#chat-input", Input).focus()

    def on_unmount(self) -> None:
        """Close the engine on exit so an armed audit is finished (RUN_ENDED
        written), pending notes are flushed, and ChatStore is closed."""
        engine = getattr(self, "_engine", None)
        if engine is not None:
            with contextlib.suppress(Exception):  # best-effort, exit comes first
                engine.close()

    def _init_engine(self) -> None:
        """Build the shared ChatEngine.

        NOTE: do NOT swallow constructor errors. A silent ``suppress(Exception)``
        here previously hid a TypeError (wrong kwargs) so every chat line died
        with "engine not available" while the pane looked healthy.
        """
        from hunter.chat.repl import ChatEngine

        self._engine = ChatEngine(
            session_id=None,
            state_dir=self._state_dir,
            options={"tui": True},
        )

    async def on_input_submitted(self, event: Input.Submitted) -> None:
        text = event.value.strip()
        if not text:
            return
        event.input.value = ""
        self._history.append(text)
        self._history_pos = len(self._history)
        log = self.query_one("#chat-log", RichLog)
        log.write(Text(f"│ {text}", style="bold"))
        # @work turns _do_turn into a Worker (non-awaitable); fire-and-forget.
        self._do_turn(text, log)

    @work(exclusive=True, group="chat", exit_on_error=False)
    async def _do_turn(self, text: str, log: RichLog) -> None:
        if self._engine is None:
            self._init_engine()
        if self._engine is None:
            log.write(
                Text("Chat engine not available — check your LLM config.", style="red")
            )
            return
        try:
            output = await asyncio.to_thread(self._engine.handle_text, text)
            reply = getattr(output, "text", "") or ""
            if reply:
                for line in reply.splitlines():
                    log.write(Text(line))
            if getattr(output, "quit", False):
                self.app.exit()
                return
        except Exception as exc:
            log.write(Text(f"└ Error: {type(exc).__name__}: {exc}", style="red"))

    def action_history_prev(self) -> None:
        if not self._history:
            return
        inp = self.query_one("#chat-input", Input)
        if self._history_pos > 0:
            self._history_pos -= 1
            inp.value = self._history[self._history_pos]

    def action_history_next(self) -> None:
        inp = self.query_one("#chat-input", Input)
        if self._history_pos < len(self._history) - 1:
            self._history_pos += 1
            inp.value = self._history[self._history_pos]
        else:
            self._history_pos = len(self._history)
            inp.value = ""

    def action_clear_input(self) -> None:
        self.query_one("#chat-input", Input).value = ""

    def action_quit_chat(self) -> None:
        self.app.exit()
