"""Arrow-key CLI menus — prompt_toolkit-based, like Claude Code.

Every prompt here replaces the old ``ask(prompt, default)`` / ``console.input``
pattern with a navigable menu:

- ``↑ ↓`` (or ``k j``) — move selection
- ``Enter`` — confirm selection (or default)
- ``Esc / Ctrl-C`` — cancel / go back

Key properties:
- NO cursor input for menus (just arrow keys)
- Footer shows available keys
- Piped / non-TTY falls back to plain rich ``console.input``
- Every function has the same signature as the old ``ask`` callable
  so wiring is drop-in.
"""

from __future__ import annotations

from collections.abc import Callable

from rich.console import Console

__all__ = [
    "interactive_menu",
    "confirm_menu",
    "text_input",
    "MenuUnavailable",
    "is_interactive",
]


class MenuUnavailable(RuntimeError):
    """Raised when stdin is not a TTY so arrow-key menus cannot render."""


def is_interactive() -> bool:
    """True when stdin is a terminal (TTY) and termios is available."""
    try:
        return (
            __import__("sys").stdin.isatty()
            and __import__("termios") is not None
        )
    except Exception:
        return False


# ──────────────────────────────────────────────────────────── utility helpers ──

def interactive_menu(
    console: Console,
    items: list[str],
    *,
    prompt_text: str = "Select:",
    default_index: int = 0,
    footer_text: str = "↑↓ navigate · Enter select · Esc back",
    ask: Callable[[str, str], str] | None = None,
    ask_prompt: str | None = None,
) -> str | None:
    """Arrow-key navigable menu. Returns the selected item label, or None on Esc.

    ``console`` is only used for the fallback path (non-TTY). When ``ask`` is
    injected (tests, automation), the fallback uses that callable with
    ``ask_prompt`` (or ``prompt_text``) — so the same code path works headless
    and honors the original prompt the caller would have used.
    """
    if not is_interactive() or not items:
        return _fallback_menu(
            console, items, prompt_text, default_index, ask=ask, ask_prompt=ask_prompt,
        )

    import sys as _sys

    index = default_index
    max_index = len(items) - 1

    import termios as _termios

    fd = _sys.stdin.fileno()
    old = _termios.tcgetattr(fd)
    try:
        while True:
            _clear_screen()
            _print_menu(items, index, prompt_text, footer_text)

            key = _read_key(fd, old)

            if key in ("up", "k"):
                index = max(0, index - 1)
            elif key in ("down", "j"):
                index = min(max_index, index + 1)
            elif key in ("enter", "\r", "\n", " "):
                return items[index]
            elif key in ("esc",):
                return None
            elif key in ("1", "2", "3", "4", "5", "6", "7", "8", "9"):
                num = int(key) - 1
                if 0 <= num <= max_index:
                    return items[num]
            elif key in ("q",):
                return None
    finally:
        _termios.tcsetattr(fd, _termios.TCSADRAIN, old)


def _clear_screen() -> None:
    """ANSI clear screen and move cursor to top-left."""
    import sys as _sys

    _sys.stdout.write("\033[2J\033[H")
    _sys.stdout.flush()


def _print_menu(items: list[str], index: int, prompt_text: str, footer_text: str) -> None:
    """Render the current menu state to stdout."""
    import sys as _sys

    lines = []
    if prompt_text:
        lines.append(f"{prompt_text}")
        lines.append("")
    for i, item in enumerate(items):
        marker = "▶" if i == index else " "
        number = f"{i + 1:2d}."
        if i == index:
            lines.append(f"\033[1;36m{marker}{number} {item}\033[0m")  # bold cyan
        else:
            lines.append(f"\033[2m  {number} {item}\033[0m")  # dim
    lines.append("")
    lines.append(f"\033[90;100m  {footer_text}  \033[0m")
    _sys.stdout.write("\n".join(lines) + "\n")
    _sys.stdout.flush()


def _read_key(fd: int, old: list) -> str:
    """Read one logical key from the terminal. Returns 'up', 'down', 'enter', 'esc', or the raw char."""
    import sys as _sys
    import termios as _termios

    _tty = __import__("tty")
    _tty.setraw(fd)
    try:
        ch = _sys.stdin.read(1)
        if ch == "\x1b":  # ESC sequence
            # Read up to 2 more bytes with a short timeout
            import select as _sel

            if _sel.select([_sys.stdin], [], [], 0.01)[0]:
                ch2 = _sys.stdin.read(1)
                if ch2 == "[":
                    if _sel.select([_sys.stdin], [], [], 0.01)[0]:
                        ch3 = _sys.stdin.read(1)
                        mapping = {"A": "up", "B": "down", "C": "right", "D": "left"}
                        return mapping.get(ch3, "esc")
                    return "esc"
                return "esc"
            return "esc"
        if ch == "\r" or ch == "\n":
            return "enter"
        if ch == "\x03":  # Ctrl-C
            raise KeyboardInterrupt
        return ch
    finally:
        _termios.tcsetattr(fd, _termios.TCSADRAIN, old)


def _fallback_menu(
    console: Console, items: list[str], prompt_text: str, default_index: int,
    ask: Callable[[str, str], str] | None = None,
    ask_prompt: str | None = None,
) -> str | None:
    """Fallback for non-TTY: plain numbered list with console.input or injected ask."""
    if ask is not None:
        # Tests / automation: use the injected callable with the original prompt.
        reply = ask(ask_prompt or prompt_text, str(default_index + 1)) or items[default_index]
        if reply.isdigit() and 1 <= int(reply) <= len(items):
            return items[int(reply) - 1]
        if reply in items:
            return reply
        return items[default_index]
    console.print(prompt_text, markup=False, highlight=False)
    for i, item in enumerate(items, 1):
        console.print(f"  {i}. {item}", markup=False, highlight=False)
    try:
        reply = console.input(
            f"choice [{default_index + 1}]: ", markup=False
        ).strip()
    except (EOFError, KeyboardInterrupt):
        return None
    if not reply:
        return items[default_index]
    if reply.isdigit() and 1 <= int(reply) <= len(items):
        return items[int(reply) - 1]
    if reply.lower() in ("q", "esc", "back"):
        return None
    return items[default_index]


def confirm_menu(
    console: Console,
    prompt_text: str = "Continue?",
    default_yes: bool = True,
    ask: Callable[[str, str], str] | None = None,
) -> bool:
    """Yes/no toggle with arrow keys. Returns True for Yes, False for No."""
    if not is_interactive():
        default = "y" if default_yes else "n"
        if ask is not None:
            return (ask(prompt_text, default) or default).lower() == "y"
        try:
            reply = console.input(f"{prompt_text} [y/N] ", markup=False).strip().lower()
        except (EOFError, KeyboardInterrupt):
            return default_yes
        return reply == "y" or (not reply and default_yes)

    choices = ["Yes", "No"]
    index = 0 if default_yes else 1
    result = interactive_menu(
        console, choices, prompt_text=prompt_text, default_index=index,
        footer_text="← → change · Enter confirm · Esc cancel", ask=ask,
    )
    if result is None:
        return default_yes
    return result == "Yes"


def text_input(
    console: Console,
    prompt_text: str,
    default: str = "",
    *,
    password: bool = False,
) -> str:
    """Single-line text input. Falls back to console.input for non-TTY."""
    if not is_interactive():
        try:
            reply = console.input(
                f"{prompt_text} [{default}]: " if default else f"{prompt_text}: ",
                markup=False,
            ).strip()
        except (EOFError, KeyboardInterrupt):
            return default
        return reply or default

    if password:
        import getpass

        return getpass.getpass(f"{prompt_text}: ")

    import sys as _sys

    _sys.stdout.write(f"\033[1;37m{prompt_text}\033[0m")
    if default:
        _sys.stdout.write(f" [\033[2m{default}\033[0m]")
    _sys.stdout.write(": ")
    _sys.stdout.flush()

    try:
        reply = _sys.stdin.readline().rstrip("\n")
    except (EOFError, KeyboardInterrupt):
        return default
    return reply.strip() or default
