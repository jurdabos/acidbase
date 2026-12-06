"""Abecedarian collation for the a6a ecosystem.

The packaged abecedary.json gives the order of every section and its
annotated rows. See docs/abecedary.md for the readable reference.
"""

from __future__ import annotations

import json
import re
from collections.abc import Iterable
from importlib.resources import files

_UNRANKED = 1_000_000

# These five vowels precede their consonant in Thai writing. The gaps in
# the consonant range are ฤ and ฦ, which represent vocalic sounds.
_THAI_VOWEL_CONSONANT = re.compile("([เ-ไ])([ก-รลว-ฮ])")


def _build_ranks() -> dict[str, int]:
    """Maps every abecedary character to its 1-based position.

    Case pairs (``Á/á``) share one position; combining marks rank as their
    family atom; duplicate characters keep their first position.
    """
    ranks: dict[str, int] = {}
    groups = json.loads(files("acidbase").joinpath("abecedary.json").read_text(encoding="utf-8"))
    # Empty glyphs annotate a family without occupying a rank (Old Persian e).
    atoms = (glyph for group in groups for glyph, _label in group["rows"] if glyph)
    for position, glyph in enumerate(atoms, 1):
        if len(glyph) == 3 and glyph[1] == "/":
            ranks.setdefault(glyph[0], position)
            ranks.setdefault(glyph[2], position)
            continue
        for ch in glyph:
            if ch == "◌":
                continue
            ranks.setdefault(ch, position)
    return ranks


#: Character to abecedary position; built once at import from the packaged abecedary.
RANKS: dict[str, int] = _build_ranks()


def abc_key(text: str) -> tuple[tuple[int, int], ...]:
    """Returns a sort key ordering strings by the ecosystem abecedary.

    Characters in the table compare by position. Other characters follow
    in code point order. A Thai preposed vowel compares immediately after
    its consonant. A proper prefix of the resulting sequence sorts first.
    Pass a known romanized reading to sort a title by its pronunciation.
    """
    if not text.isascii():
        text = _THAI_VOWEL_CONSONANT.sub(r"\2\1", text)
    return tuple((RANKS[ch], 0) if ch in RANKS else (_UNRANKED, ord(ch)) for ch in text)


def abc_sorted(items: Iterable[str]) -> list[str]:
    """Returns *items* sorted abecedarianly (stable for equal keys)."""
    return sorted(items, key=abc_key)
