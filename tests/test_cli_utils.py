"""Unit tests for the canonical Rich-backed CLI help formatting."""

from __future__ import annotations

from itertools import takewhile

import click
from click.testing import CliRunner

from acidbase import cli_utils
from acidbase.cli_utils import RichGroup, _command_short_help, group


def _long_help_command() -> click.Command:
    """Returns a command whose help is long enough that Click's default 45-char truncation would cut it."""
    return click.Command(
        name="patch",
        help="Find vulnerable repos owner-wide, patch each, and verify alerts clear afterwards.",
        callback=lambda: None,
    )


class TestCommandShortHelp:
    """Tests for the non-truncating short-help extractor."""

    def test_returns_full_first_paragraph(self) -> None:
        """Verifies the whole first paragraph survives, not just the first 45 chars."""
        cmd = _long_help_command()
        help_text = _command_short_help(cmd)
        assert help_text == "Find vulnerable repos owner-wide, patch each, and verify alerts clear afterwards."
        # The word Click's default truncation would have cut after.
        assert "afterwards." in help_text

    def test_stops_at_first_paragraph_break(self) -> None:
        """Verifies only the first paragraph is kept when help has multiple paragraphs."""
        cmd = click.Command(
            name="x",
            help="First paragraph summary.\n\nSecond paragraph with details that must not appear in the listing.",
            callback=lambda: None,
        )
        assert _command_short_help(cmd) == "First paragraph summary."

    def test_empty_when_no_help(self) -> None:
        """Verifies the empty string when a command carries no help text."""
        cmd = click.Command(name="x", callback=lambda: None)
        assert _command_short_help(cmd) == ""

    def test_joins_a_paragraph_wrapped_in_the_source(self) -> None:
        """
        Verifies a first paragraph spread over several docstring lines comes back as one line, without its indent.
        """

        @click.command()
        def corpus() -> None:
            """
            Keeps the registry of where our texts lie, and the searchable copies of their files,
            under DATA_DIR/corpus.

            Details that stay out of the listing.
            """

        assert _command_short_help(corpus) == (
            "Keeps the registry of where our texts lie, and the searchable copies of their files, under DATA_DIR/corpus."
        )

    def test_stops_at_form_feed(self) -> None:
        """
        Verifies text after a form feed stays out of the listing, as in Click's own help.
        """
        cmd = click.Command(name="x", help="Summary for the listing.\f\nNotes for developers.", callback=lambda: None)
        assert _command_short_help(cmd) == "Summary for the listing."


class TestRichGroupHelp:
    """Tests for the non-truncating group help rendering."""

    def test_group_help_does_not_truncate_command_descriptions(self) -> None:
        """The full command description appears in `--help`, with no trailing ellipsis.

        Regression for the Click default that chopped each command's short help
        to 45 chars (``patch ... verify...``); the Quarto-style RichGroup wraps
        the whole first paragraph instead.
        """
        cmd = _long_help_command()

        @click.group(cls=RichGroup, help="Demo CLI.")
        def demo() -> None:
            """Demo group."""

        demo.add_command(cmd)

        result = CliRunner().invoke(demo, ["--help"])
        assert result.exit_code == 0, result.output
        # Rich wraps the description across lines; collapsing whitespace lets us
        # assert the full sentence survived without caring where it broke.
        flat = " ".join(result.output.split())
        assert "verify alerts clear afterwards." in flat
        # No ellipsis-truncation marker on the patched command's line.
        assert "verify..." not in flat

    def test_group_help_lists_every_command(self) -> None:
        """Every non-hidden command shows up in the listing."""
        a = click.Command(name="alpha", help="Alpha summary.", callback=lambda: None)
        b = click.Command(name="beta", help="Beta summary.", callback=lambda: None)
        hidden = click.Command(name="ghost", help="Hidden.", hidden=True, callback=lambda: None)

        @click.group(cls=RichGroup)
        def demo() -> None:
            """Demo group."""

        demo.add_command(a)
        demo.add_command(b)
        demo.add_command(hidden)

        result = CliRunner().invoke(demo, ["--help"])
        assert result.exit_code == 0, result.output
        assert "alpha" in result.output
        assert "Alpha summary." in result.output
        assert "beta" in result.output
        assert "Beta summary." in result.output
        # Hidden commands stay out of the listing.
        assert "ghost" not in result.output


class TestHelpWidth:
    """
    Tests that help follows the terminal's width instead of Click's 80-column cap.
    """

    @staticmethod
    def _wide_demo() -> click.Group:
        """
        Returns a RichGroup holding one command with a long description and a long option help.
        """

        @group(help="Demo CLI.")
        def demo() -> None:
            """Demo group."""

        @demo.command(
            help="Find vulnerable repos owner-wide, patch each one, and verify that the alerts clear afterwards."
        )
        @click.option("--note", help="A long option description that Click would wrap at 78 columns on any terminal.")
        def patch(note: str) -> None:
            """Patch command."""

        return demo

    def test_group_help_uses_terminal_width(self, monkeypatch) -> None:
        """
        Verifies a 200-column terminal keeps a 90-character description on one line, with no trailing padding.
        """
        monkeypatch.setenv("COLUMNS", "200")
        demo = self._wide_demo()
        ctx = demo.make_context("demo", [], resilient_parsing=True)
        help_text = ctx.get_help()
        assert ctx.max_content_width == cli_utils.HELP_MAX_CONTENT_WIDTH
        assert any(
            "verify that the alerts clear afterwards." in line and "Find" in line for line in help_text.splitlines()
        )
        assert all(line == line.rstrip() for line in help_text.splitlines())

    def test_subcommand_inherits_uncapped_width(self, monkeypatch) -> None:
        """
        Verifies a plain Click subcommand under a RichGroup also wraps at the terminal's width.
        """
        monkeypatch.setenv("COLUMNS", "200")
        demo = self._wide_demo()
        parent = demo.make_context("demo", [], resilient_parsing=True)
        sub = demo.commands["patch"].make_context("patch", [], parent=parent, resilient_parsing=True)
        assert any("on any terminal." in line and "A long option" in line for line in sub.get_help().splitlines())

    def test_narrow_terminal_still_wraps(self, monkeypatch) -> None:
        """
        Verifies a 60-column terminal still wraps the listing within its width.
        """
        monkeypatch.setenv("COLUMNS", "60")
        demo = self._wide_demo()
        help_text = demo.make_context("demo", [], resilient_parsing=True).get_help()
        assert max(len(click.unstyle(line)) for line in help_text.splitlines()) <= 58

    def test_explicit_context_setting_wins(self) -> None:
        """
        Verifies a caller's own max_content_width survives the uncapped default.
        """

        @group(context_settings={"max_content_width": 100, "help_option_names": ["-h", "--help"]})
        def demo() -> None:
            """Demo group."""

        assert demo.context_settings == {"max_content_width": 100, "help_option_names": ["-h", "--help"]}


class TestSourceWrappedHelp:
    """
    Tests that a description wrapped in the source is wrapped again by the terminal, not where the source broke it.
    """

    @staticmethod
    def _listing(columns: str, monkeypatch) -> list[str]:
        """
        Returns the unstyled help lines of a group whose one command has a docstring wrapped in the source.
        """
        monkeypatch.setenv("COLUMNS", columns)

        @group()
        def demo() -> None:
            """Demo CLI."""

        @demo.command()
        def corpus() -> None:
            """
            Keeps the registry of where our Spanish texts lie, and the searchable copies of their PDFs and Word files,
            under DATA_DIR/corpus.
            """

        help_text = demo.make_context("demo", [], resilient_parsing=True).get_help()
        return [click.unstyle(line) for line in help_text.splitlines()]

    def test_wide_terminal_keeps_one_line(self, monkeypatch) -> None:
        """
        Verifies a 200-column terminal shows the whole description on the command's own line.
        """
        lines = self._listing("200", monkeypatch)
        assert any(line.lstrip().startswith("corpus") and line.endswith("under DATA_DIR/corpus.") for line in lines)

    def test_continuation_lines_align_with_the_description(self, monkeypatch) -> None:
        """
        Verifies a 60-column terminal wraps the description with every continuation line under its first word.
        """
        lines = self._listing("60", monkeypatch)
        start = next(i for i, line in enumerate(lines) if line.lstrip().startswith("corpus"))
        column = lines[start].index("Keeps")
        # Collecting the command's continuation lines, which end at the blank line closing the section
        continuation = list(takewhile(str.strip, lines[start + 1 :]))
        assert continuation
        assert all(len(line) - len(line.lstrip()) == column for line in continuation)


class TestSubgroups:
    """
    Tests that subgroups declared on a RichGroup inherit its help rendering.
    """

    def test_parent_group_decorator_builds_rich_group(self) -> None:
        """
        Verifies `@cli.group()` yields a RichGroup whose listing keeps the full description.
        """

        @group()
        def cli() -> None:
            """Demo CLI."""

        @cli.group("docs", invoke_without_command=True)
        def docs() -> None:
            """Docs subgroup."""

        docs.add_command(_long_help_command())
        assert docs.__class__ is RichGroup
        result = CliRunner().invoke(cli, ["docs", "--help"])
        assert result.exit_code == 0, result.output
        assert "verify alerts clear afterwards." in " ".join(result.output.split())


class TestUnicodeSafety:
    """Tests for the UTF-8 stream guard on the shared group."""

    def test_main_reconfigures_streams_before_dispatch(self, monkeypatch) -> None:
        """RichGroup.main calls ensure_unicode_safe_streams so non-ASCII help survives.
        On Windows the legacy console code page cannot encode em dashes and the
        like; consumer CLIs used to be saved only by Click truncating the line
        before the first such character.
        """
        called: list[bool] = []
        monkeypatch.setattr(cli_utils, "ensure_unicode_safe_streams", lambda: called.append(True))

        @click.group(cls=RichGroup)
        def demo() -> None:
            """Demo group."""

        demo.add_command(click.Command(name="x", help="Dash \u2014 here.", callback=lambda: None))
        result = CliRunner().invoke(demo, ["--help"], standalone_mode=False)
        assert result.exit_code == 0, result.output
        assert called, "ensure_unicode_safe_streams was not called by RichGroup.main"

    def test_non_ascii_help_survives_rendering(self) -> None:
        """An em dash in a command's help reaches the rendered listing intact."""

        @click.group(cls=RichGroup)
        def demo() -> None:
            """Demo group."""

        demo.add_command(
            click.Command(name="dashy", help="Prompts for input \u2014 no flags needed.", callback=lambda: None)
        )
        result = CliRunner().invoke(demo, ["--help"])
        assert result.exit_code == 0, result.output
        assert "\u2014" in result.output


class TestGroupDecorator:
    """Tests for the ergonomic group() decorator wrapper."""

    def test_decorator_defaults_to_rich_group(self) -> None:
        """`group()` produces a RichGroup so consumer repos get the nicer help for free."""

        # The decorator must be applied to a function to yield the Group instance.
        @group(help="Wrapped.")
        def decorated() -> None:
            """Wrapped group."""

        assert isinstance(decorated, click.Group)
        assert decorated.__class__ is RichGroup
        # The help text and a registered command render without truncation.
        decorated.add_command(_long_help_command())
        result = CliRunner().invoke(decorated, ["--help"])
        assert result.exit_code == 0, result.output
        flat = " ".join(result.output.split())
        assert "verify alerts clear afterwards." in flat
