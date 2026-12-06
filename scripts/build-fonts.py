#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Harmony contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Cuts the static font instances the desktop app embeds (crates/harmony-desktop/assets/fonts).

iced's text engine handles variable fonts poorly, so each weight is pinned into its own file,
subset to Latin, Latin Extended, Greek, Cyrillic and common symbols, and given a plain family name
("Inter", "Newsreader") with the weight in OS/2 usWeightClass, which is how the engine picks a weight.

Build-time tool, not a project dependency. Needs fontTools:
  python3 -m venv /tmp/v && /tmp/v/bin/pip install fonttools
  /tmp/v/bin/python scripts/build-fonts.py DIR   # DIR holds Inter.ttf, Newsreader.ttf, NewsreaderItalic.ttf
                                                 # (google/fonts, ofl/inter and ofl/newsreader, SIL OFL 1.1)
"""

import sys
from pathlib import Path

from fontTools import subset
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont

OUT = Path(__file__).resolve().parent.parent / "crates/harmony-desktop/assets/fonts"

# (source file, family, [(style name, weight, italic, extra axes)])
JOBS = [
    ("Inter.ttf", "Inter", [("Regular", 400, False, {"opsz": 14}),
                            ("SemiBold", 600, False, {"opsz": 14}),
                            ("Bold", 700, False, {"opsz": 14})]),
    ("Newsreader.ttf", "Newsreader", [("Regular", 400, False, {"opsz": 24}),
                                      ("Medium", 500, False, {"opsz": 24})]),
    ("NewsreaderItalic.ttf", "Newsreader", [("Italic", 400, True, {"opsz": 24})]),
]

UNICODES = (
    list(range(0x20, 0x7F)) + list(range(0xA0, 0x250)) + list(range(0x370, 0x400))
    + list(range(0x400, 0x530)) + list(range(0x1E00, 0x1F00)) + list(range(0x2010, 0x2060))
    + [0x20AC, 0x2122, 0x2190, 0x2191, 0x2192, 0x2193, 0x2212, 0x2713, 0x2022, 0x2026]
)


def build(src: Path, family: str, style: str, weight: int, italic: bool, axes: dict) -> None:
    f = TTFont(src)
    f = instantiateVariableFont(f, {"wght": weight, **axes}, inplace=False)
    opts = subset.Options()
    opts.layout_features = ["*"]
    opts.name_IDs = [0, 1, 2, 3, 4, 5, 6, 13, 14]
    opts.notdef_outline = True
    sub = subset.Subsetter(opts)
    sub.populate(unicodes=UNICODES)
    sub.subset(f)
    name = f["name"]
    full = f"{family} {style}"
    ps = f"{family}-{style}"
    for rec in list(name.names):
        if rec.nameID in (16, 17, 21, 22, 25):
            name.removeNames(nameID=rec.nameID)
    for nid, val in ((1, family), (2, "Italic" if italic else "Regular"), (4, full), (6, ps)):
        name.setName(val, nid, 3, 1, 0x409)
        name.setName(val, nid, 1, 0, 0)
    # Weights other than Regular/Bold need no style-linking name; the engine reads usWeightClass.
    f["OS/2"].usWeightClass = weight
    sel = f["OS/2"].fsSelection & ~0b1100001
    f["OS/2"].fsSelection = sel | (0b1 if italic else 0b1000000)
    f["head"].macStyle = 2 if italic else 0
    for tag in ("STAT",):
        if tag in f:
            del f[tag]
    out = OUT / f"{family}-{style}.ttf"
    f.save(out)
    print(out.name, out.stat().st_size)


def main() -> None:
    src = Path(sys.argv[1])
    for file, family, styles in JOBS:
        for style, weight, italic, axes in styles:
            build(src / file, family, style, weight, italic, axes)


if __name__ == "__main__":
    main()
