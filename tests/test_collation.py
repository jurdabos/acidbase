"""Tests for the ecosystem abecedary collation."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

from acidbase.collation import RANKS, abc_key, abc_sorted


def test_case_is_interleaved_not_capitals_first() -> None:
    """Orders A a B b ... rather than codepoint order's A B ... a b."""
    assert abc_sorted(["b", "B", "a", "A", "Z", "z"]) == ["A", "a", "B", "b", "Z", "z"]


def test_zone_p_punctuation_precedes_every_letter() -> None:
    """Sorts `_`, `[`, `^`, `` ` ``, `{`, `~` before `A`, unlike codepoint order."""
    assert abc_sorted(["a", "A", "~", "_", "[", "{", "^", "`"]) == ["[", "^", "_", "`", "{", "~", "A", "a"]


def test_zone_p_internal_order_follows_the_abecedary() -> None:
    """Keeps ASCII 33..63 first, then the inverted Spanish marks, then `@`, then 91..96."""
    assert abc_sorted(["@", "\u00a1", "\u00bf", "?", "!", "_"]) == ["!", "?", "\u00bf", "\u00a1", "@", "_"]


def test_proper_prefix_sorts_first() -> None:
    """Places `env` before `env/` and `env.bak/`."""
    assert abc_sorted(["env/", "env.bak/", "env"]) == ["env", "env.bak/", "env/"]


def test_accented_letter_follows_its_base_letter() -> None:
    """Sorts `á` after `A`/`a` and before `B`."""
    assert abc_key("A") < abc_key("a") < abc_key("\u00e1") < abc_key("B")


def test_gitignore_example_from_the_bug_report() -> None:
    """Merges rules from separate template sections into one abecedarian run."""
    rules = [".serena/", "*.backup", "*.bak", "app_backup/", "*$py.class", "/Backup.egg-info/", "__pycache__/"]
    assert abc_sorted(rules) == [
        "*$py.class",
        "*.backup",
        "*.bak",
        ".serena/",
        "/Backup.egg-info/",
        "__pycache__/",
        "app_backup/",
    ]


def test_sorts_digits_case_accents_and_families() -> None:
    """Verifies digits first, A < a < Á, and letter-family variants in place."""
    names = ["Zoo", "ambient", "Áttekintés", "2020", "Alvás", "Öreg", "Őrült", "Oz", "alpha", "ß-something"]
    assert abc_sorted(names) == [
        "2020",
        "Alvás",
        "alpha",
        "ambient",
        "Áttekintés",
        "Oz",
        "Öreg",
        "Őrült",
        "ß-something",
        "Zoo",
    ]


def test_case_pairs_share_one_rank() -> None:
    """Verifies that accented case pairs such as Á/á compare equal."""
    assert abc_key("Árpi") == abc_key("árpi")


def test_curated_variant_order_within_a_family() -> None:
    """Verifies the reference's variant order instead of codepoint order."""
    # Á/á (acute) outranks À/à (grave), and pairs interleave capitals with
    # smalls, so `à la carte` follows `Ångström` in codepoint order but not here.
    assert abc_key("Álmodozók") < abc_key("à la carte")
    assert abc_sorted(["à la carte", "Äther", "Ångström", "Álmodozók"]) == [
        "Álmodozók",
        "à la carte",
        "Äther",
        "Ångström",
    ]


def test_studied_scripts_sit_inside_letter_families() -> None:
    """Verifies Greek, Hebrew and Devanagari placement against Latin Z."""
    assert abc_sorted(["Zebra", "Βροχή", "bacon"]) == ["bacon", "Βροχή", "Zebra"]
    assert abc_key("אביב") < abc_key("Béla")


def test_playlist_names_sort_by_family_and_supplied_reading() -> None:
    """Uses the known reading for sorting while preserving the original title."""
    titles = [
        "2020 mixtape",
        "[instrumental]",
        "_b-sides",
        "Amore",
        "apple",
        "az alternatív",
        "Álmodozók",
        "à la carte",
        "Äther",
        "Ångström",
        "अराग",
        "Béla",
        "bácon",
        "Βροχή",
        "Évek albumai",
        "Ελλάδα",
        "Γειά σου",
        "กาลครั้งหนึ่ง",
        "日本の音楽",
        "Русский рок",
        "Zebra",
    ]
    readings = {"日本の音楽": "nihon no ongaku"}
    assert sorted(reversed(titles), key=lambda title: abc_key(readings.get(title, title))) == titles


def test_unsupplied_readings_and_unknown_characters_use_code_point_order() -> None:
    assert abc_sorted(["日本の音楽", "かな", "Zebra", "🔊"]) == ["Zebra", "かな", "日本の音楽", "🔊"]


def test_every_modern_russian_case_pair_has_a_shared_rank() -> None:
    alphabet = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"
    assert len({RANKS[letter] for letter in alphabet}) == 33
    assert all(RANKS[letter] == RANKS[letter.upper()] for letter in alphabet)
    assert abc_key("R") < abc_key("Русский рок") < abc_key("S")
    assert abc_key("Z") < abc_key("Жук") < abc_key("Ъ") < abc_key("Ь") < abc_key("日")


def test_thai_preposed_vowels_compare_after_each_of_the_44_consonants() -> None:
    consonants = "กขฃคฅฆงจฉชซฌญฎฏฐฑฒณดตถทธนบปผฝพฟภมยรลวศษสหฬอฮ"
    assert len({RANKS[letter] for letter in consonants}) == 44
    for vowel in "เแโใไ":
        for consonant in consonants:
            assert abc_key(vowel + consonant) == abc_key(consonant) + abc_key(vowel)
        for other in ("A", "ฤ", "ฦ", "่", "日"):
            assert abc_key(vowel + other) == abc_key(vowel) + abc_key(other)
    assert abc_key("K") < abc_key("กาลครั้งหนึ่ง") < abc_key("L")
    assert abc_key("K") < abc_key("เกาะ") < abc_key("L")
    assert abc_key("เกาะโต") == tuple((RANKS[ch], 0) for ch in "กเาะตโ")


def test_circumflex_i_and_e_sort_with_their_own_vowels() -> None:
    assert RANKS["È"] < RANKS["Ê"] == RANKS["ê"] < RANKS["F"]
    assert RANKS["Ì"] < RANKS["Î"] == RANKS["î"] < RANKS["J"]


def test_published_reference_matches_the_packaged_rows() -> None:
    renderer = Path(__file__).resolve().parents[1] / "scripts" / "render_abecedary.py"
    subprocess.run([sys.executable, str(renderer), "--check"], check=True)


def test_reference_positions() -> None:
    """Pins family orderings from the annotated abecedary."""
    assert RANKS["A"] < RANKS["a"] < RANKS["Á"] < RANKS["B"]
    assert RANKS["O"] < RANKS["o"] < RANKS["Ó"] < RANKS["Ö"] < RANKS["Ő"] < RANKS["P"]
    assert RANKS["U"] < RANKS["Ü"] < RANKS["Ű"] < RANKS["V"]
    assert RANKS["E"] < RANKS["e"] < RANKS["É"] < RANKS["F"]
