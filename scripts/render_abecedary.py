"""Render the abecedary reference from the data shipped in the acidbase package."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "src" / "acidbase" / "abecedary.json"
REFERENCE = ROOT / "docs" / "abecedary.md"

INTRO = """# Cross-language abecedary

The acidbase collation starts with controls, digits and punctuation in Zone P.
The A–Z families follow. Each begins with the Latin capital and lowercase
letters, then the variants in the order shown. After Z come the floating marks
and the Russian hard and soft signs. Characters outside the table sort after
all ranked characters, by Unicode code point.

The numbered entries give the order of the atoms. A slash between two letters
groups them at the same rank. The dotted circle makes a combining mark visible.
If a character occurs in more than one entry, the first entry determines its rank.
An em dash in the rank column marks a note without a sorting atom.

Edit the [packaged data](../src/acidbase/abecedary.json) to change a row.
The JSON arrays preserve the order of sections and the order of rows within each section.
Regenerate this reference with `python scripts/render_abecedary.py`.

## Languages and family assignments

The original inventory covers Danish (DA), German (DE), Spanish (ES), Ancient
Greek (GRC), Biblical Hebrew (HBO), Hindi (HI), Hittite (HIT, using Sumero-Akkadian
sign values), Hungarian (HU), Italian (IT), Latin (LA), Old Persian (PEO), Sanskrit
(SA), Thai (TH), Vietnamese (VN in the original annotations), Carian (XCR) and
Mandarin (ZH, through Hanyu Pinyin). English uses the basic Latin letters.

**Russian.** Each letter of the modern Russian alphabet has one rank, shared
by its uppercase and lowercase forms. Acidbase takes the first Latin base letter
of the ALA–LC romanization to select a family. Thus Р places `Русский рок`
under R, Ж (Zh) belongs to Z, Ё (Ë) to E, and Й (Ĭ), Ю (I͡u) and Я (I͡a) to I.
The hard sign Ъ and soft sign Ь have separate ranks in the final section.
[ALA–LC Russian romanization table (2012)][russian]

**Thai.** All 44 consonants have distinct ranks, including ฃ and ฅ. Their
syllable-initial forms in the Royal Thai General System of Transcription
determine the family, with Thai alphabet order within each family. ก (k) places
`กาลครั้งหนึ่ง` under K. Acidbase assigns ฑ to T for its initial *th* reading
(it can also be read *d*) and assigns the initial vowel carrier อ to A.
[UNGEGN Thai romanization table and notes][thai]

Five Thai vowels (เ แ โ ใ ไ) are written before their consonant. Where one
immediately precedes a Thai consonant, the sort key compares the consonant
first and the vowel second. Thus เก sorts under ก in the K family while the
displayed text retains its written order. [Unicode Collation Algorithm, §6.1.1][uca]

## Sorting a title by a supplied reading

For Japanese titles, a caller can supply a romanized reading for the whole
title. A reading can depend on the word and language in which a character
appears. For example, Japan’s National Diet Library gives ニホン ノ オンガク
for the title 日本の音楽. Its romanization, `Nihon no ongaku`, puts the title
in the N family. [National Diet Library title record][ndl]

```python
from acidbase.collation import abc_key

titles = ["Русский рок", "日本の音楽", "กาลครั้งหนึ่ง"]
readings = {"日本の音楽": "Nihon no ongaku"}
ordered = sorted(titles, key=lambda title: abc_key(readings.get(title, title)))
assert ordered == ["กาลครั้งหนึ่ง", "日本の音楽", "Русский рок"]
```

Han ideographs and kana without a supplied reading use the code-point fallback.
The reading affects comparison alone, so the result keeps each original title.

[russian]: https://www.loc.gov/catdir/cpso/romanization/russian.pdf
[thai]: https://arhiiv.eki.ee/wgrs/rom1_th.htm
[uca]: https://www.unicode.org/reports/tr10/
[ndl]: https://ndlsearch.ndl.go.jp/books/R100000039-I1761346
"""


def display_glyph(glyph: str) -> str:
    """Make invisible characters legible without putting control bytes in Markdown."""
    if not glyph:
        return ""
    if glyph == " " or not glyph.isprintable():
        return f"U+{ord(glyph):04X}"
    return glyph


def render() -> str:
    """Return a UTF-8-ready reference with the annotated rows and sample sequence."""
    groups = json.loads(DATA.read_text(encoding="utf-8"))
    lines = [INTRO.rstrip()]
    samples = []
    rank = 0
    for group in groups:
        lines.extend(["", f"## {group['section']}", "", "```text"])
        sample = []
        for glyph, label in group["rows"]:
            if glyph:
                rank += 1
            number = f"{rank:04d}" if glyph else "   —"
            line = f"{number}  {display_glyph(glyph)}"
            if label:
                line += f"  {label}"
            lines.append(line)
            if glyph and glyph.isprintable() and glyph != " ":
                sample.append(glyph)
        lines.append("```")
        samples.append(" ".join(sample))
    lines.extend(["", "## Collation test string", "", "Visible glyphs in order, one section per line.", "", "```text"])
    lines.extend(samples)
    lines.append("```")
    return "\n".join(lines) + "\n"


def main() -> None:
    """Write the reference or check that the committed version is current."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="report whether the reference matches the data")
    args = parser.parse_args()
    result = render()
    if args.check:
        if not REFERENCE.exists() or REFERENCE.read_text(encoding="utf-8") != result:
            raise SystemExit("Regenerate docs/abecedary.md with python scripts/render_abecedary.py")
    else:
        REFERENCE.write_text(result, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
