"""
Canonical Rich-backed Click help formatting for the acidbase ecosystem.

The default Click group listing truncates each command's short description to
a fixed width (``get_short_help_str(limit=45)``), so longer help strings end
with an ellipsis and the user has to run ``<cmd> --help`` to read the rest.
:class:`RichGroup` replaces that with a Quarto-style two-column layout: the
command name in bold, the full first paragraph of its help wrapped onto
aligned continuation lines, no truncation.

Adoption:

* acidbase itself: ``@click.group(cls=RichGroup, ...)`` on the top-level group
  (``src/acidbase/cli.py``).
* Consumer repos that build their own Click group and mount
  ``acidbase.push.push_command`` (tcnvsrnn, transcriber, ratemyhuman, ...):
  import and pass ``cls=RichGroup`` so the whole CLI inherits the same look.
  Typer-based repos (uteal) already render help through Rich and are
  unaffected; they only need this if they expose a bare-Click subgroup.

Click also clamps all help text to 80 columns (``max_content_width``), which
left the help in the left third of a wide terminal. :class:`RichGroup` lifts
that cap, so the terminal's own width decides, and every subcommand inherits
the setting through its parent context. ``COLUMNS`` still narrows it.
"""

from __future__ import annotations

import inspect
import io
import sys
from typing import Any, Callable, Optional, Sequence, cast

import click
from rich.console import Console
from rich.table import Table

from acidbase.push import ensure_unicode_safe_streams

# Lifting Click's cap: help is min(terminal columns, max_content_width) - 2 wide, so the terminal decides
HELP_MAX_CONTENT_WIDTH = sys.maxsize


def _command_short_help(command: click.Command) -> str:
    """Returns the full first paragraph of a command's help, without truncation.

    Click's ``get_short_help_str(limit=45)`` chops the description to fit the
    group listing; we want the whole first paragraph so :class:`RichGroup` can
    wrap it to the terminal width instead. Click stores a docstring as written,
    so a paragraph wrapped in the source arrives with its line breaks and
    indentation, which Rich would keep; the paragraph is joined into one line,
    as Click's own short help does. Text after a form feed stays out, as in
    Click. Falls back to the empty string when the command carries neither
    ``short_help`` nor ``help``.
    """
    text = inspect.cleandoc(command.short_help or command.help or "").partition("\f")[0]
    return " ".join(text.split("\n\n")[0].split())


def _render_commands_block(commands: Sequence[tuple[str, click.Command]], width: int) -> str:
    """Returns a Rich-rendered, non-truncating two-column command listing as text.

    The string carries ANSI codes (``force_terminal=True``); Click's ``echo``
    strips them when the output is piped, so the block is coloured on a
    terminal and plain text when redirected — matching Click's own behaviour
    for the rest of the help.
    """
    table = Table(show_header=False, box=None, padding=(0, 2), width=width)
    table.add_column(style="bold cyan", no_wrap=True)
    table.add_column(overflow="fold", ratio=1)
    for name, command in commands:
        table.add_row(name, _command_short_help(command))
    buf = io.StringIO()
    console = Console(
        file=buf,
        force_terminal=True,
        width=width,
        color_system="auto",
        legacy_windows=False,
        highlight=False,
        soft_wrap=False,
    )
    console.print(table)
    # Stripping the padding Rich adds up to the table width, which a resized terminal would rewrap into blank lines
    return "\n".join(line.rstrip() for line in buf.getvalue().rstrip("\n").split("\n"))


class RichGroup(click.Group):
    """
    Provides a :class:`click.Group` whose ``--help`` uses the terminal's width and never truncates.

    The constructor lifts Click's 80-column cap on help text, and
    ``format_commands`` wraps each command's full first paragraph instead of
    cutting it at 45 characters. Every other help section (options,
    description, epilog) keeps Click's default rendering. Subgroups declared
    with ``@cli.group(...)`` are built as :class:`RichGroup` too, through
    ``group_class = type``.
    """

    group_class = type

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        """
        Builds the group with an uncapped ``max_content_width`` unless the caller set one.
        """
        super().__init__(*args, **kwargs)
        self.context_settings = {"max_content_width": HELP_MAX_CONTENT_WIDTH, **self.context_settings}

    def main(self, *args: Any, **kwargs: Any) -> Any:
        """Reconfigures the output streams to UTF-8, then dispatches normally.

        Windows consoles and pipes default to a legacy code page (cp1250 here),
        which cannot encode the non-ASCII characters that routinely appear in
        command docstrings (em dashes, arrows, accented words) or in a
        command's own output (the check-mark/circled-digit progress glyphs).
        Click's old 45-char truncation hid this by cutting most lines before
        the first such character; now that the full first paragraph is shown,
        an unreconfigured stream renders them as ``?``/replacement chars.
        Routing every adopting CLI through the same guard that
        :func:`acidbase.push.run_push` already uses means consumer ``main()``
        functions do not each have to remember to call it.
        """
        ensure_unicode_safe_streams()
        return super().main(*args, **kwargs)

    def format_commands(self, ctx: click.Context, formatter: click.HelpFormatter) -> None:
        commands: list[tuple[str, click.Command]] = []
        for subcommand in self.list_commands(ctx):
            cmd = self.get_command(ctx, subcommand)
            if cmd is None or cmd.hidden:
                continue
            commands.append((subcommand, cmd))
        if not commands:
            return
        # The table's own 2-char left cell padding mirrors the section indent
        # Click applies to write_dl, so the block lines up under the heading.
        rendered = _render_commands_block(commands, width=formatter.width)
        with formatter.section("Commands"):
            formatter.write(rendered)
            formatter.write("\n")


def group(name: Optional[str] = None, **attrs: Any) -> Callable[..., click.Group]:
    """Decorator wrapper mirroring :func:`click.group` but defaulting to :class:`RichGroup`.

    Passes through every keyword (``help``, ``invoke_without_command``, etc.);
    ``cls`` is forced to :class:`RichGroup` unless the caller overrides it, so
    consumer repos can drop in ``from acidbase.cli_utils import group`` and get
    the nicer help without remembering the ``cls=`` argument.
    """
    attrs.setdefault("cls", RichGroup)
    return cast("Callable[..., click.Group]", click.group(name, **attrs))
