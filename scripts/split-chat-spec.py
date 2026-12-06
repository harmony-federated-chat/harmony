#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Harmony contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Splits docs/spec/harmony-chat.md into docs/spec/chat/, one file per part, and turns
harmony-chat.md into an index. One-off and mechanical: section text is copied unchanged, and
the script checks that every line of the old file lands in exactly one part.

Sections 2, 4 and 5 are long, so each of their subsections (###) gets its own file in a folder.
The other sections are one file each. The decisions block "### 10.1", which sits after Appendix A
in the old file, moves to the section 10 file. Section numbers stay as they were, so "chat spec
§4.3" references keep working.

Usage: scripts/split-chat-spec.py [path/to/harmony-chat.md]
"""

import re
import sys
from pathlib import Path

SPLIT_DEEP = {"2", "4", "5"}
# REUSE-IgnoreStart
HEADER = (
    "<!-- SPDX-FileCopyrightText: 2026 Harmony contributors -->\n"
    "<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->\n\n"
)
# REUSE-IgnoreEnd


def slug(title: str) -> str:
    s = re.sub(r"\(.*?\)", "", title)  # drop "(host, v0.2)" and the like
    s = re.sub(r"[^a-z0-9]+", "-", s.lower()).strip("-")
    return "-".join(s.split("-")[:6])


def anchor(title: str) -> str:
    """GitHub's heading anchor: lowercase, punctuation dropped, spaces to hyphens."""
    s = re.sub(r"[^\w\- ]", "", title.lower())
    return s.replace(" ", "-")


def main() -> None:
    src = Path(sys.argv[1] if len(sys.argv) > 1 else "docs/spec/harmony-chat.md")
    lines = src.read_text().splitlines(keepends=True)
    out_dir = src.parent / "chat"

    # The preamble: everything before "## 1.".
    first = next(i for i, l in enumerate(lines) if l.startswith("## 1."))
    preamble = lines[:first]

    # Top-level sections.
    tops = [i for i, l in enumerate(lines) if l.startswith("## ")] + [len(lines)]
    parts = []  # (relative path, title for the index, level, lines)
    moved = []  # "### 10.1" block, appended to section 10
    heads = {}  # first file of a split section -> (section title, folder)
    for a, b in zip(tops, tops[1:]):
        body = lines[a:b]
        title = body[0][3:].strip()
        m = re.match(r"(\d+)\.\s+(.*)", title)
        if m:
            num, name = m.group(1), m.group(2)
            stem = f"{int(num):02d}-{slug(name)}"
        else:  # Appendix A
            num, name = None, title
            stem = slug(title)
        # Pull a trailing "### 10.x" out of the appendix.
        if num is None:
            for j, l in enumerate(body):
                if re.match(r"### 10\.\d", l):
                    moved = body[j:]
                    body = body[:j]
                    break
        if num in SPLIT_DEEP:
            subs = [j for j, l in enumerate(body) if l.startswith("### ")] + [len(body)]
            # The "## N." line and its intro go with the first subsection.
            for k, (c, d) in enumerate(zip(subs, subs[1:])):
                chunk = body[c:d] if k else body[:d]
                st = body[c][4:].strip()
                sm = re.match(r"(\d+)\.(\d+)\s+(.*)", st)
                fname = f"{int(sm.group(2)):02d}-{slug(sm.group(3))}.md"
                parts.append((f"{stem}/{fname}", st, 3, chunk))
            heads[parts[-len(subs) + 1][0]] = (title, stem)
        else:
            parts.append((f"{stem}.md", title, 2, body))
    # Section 10 gets the moved decisions block.
    for i, (p, t, lvl, body) in enumerate(parts):
        if t.startswith("10."):
            if body and body[-1].strip():
                body = body + ["\n"]
            parts[i] = (p, t, lvl, body + moved)

    # Check: every line of the old file is in the preamble or exactly one part.
    rebuilt = sorted(preamble + [l for _, _, _, b in parts for l in b])
    assert rebuilt == sorted(lines), "text was lost or duplicated"

    out_dir.mkdir(exist_ok=True)
    index = []
    for path, title, level, body in parts:
        f = out_dir / path
        f.parent.mkdir(parents=True, exist_ok=True)
        depth = path.count("/")
        up = "../" * (depth + 1)
        nav = f"Part of the [harmony-chat specification]({up}harmony-chat.md).\n\n"
        text = "".join(body).rstrip("\n") + "\n"
        f.write_text(HEADER + nav + text)
        index.append((path, title, level))

    # The headings of every part, for the table of contents (### inside one-file sections too).
    toc = ["## Contents\n\n"]
    index.sort(key=lambda e: e[0])  # numbered files: section order, not old file order
    for path, title, level in index:
        if path in heads:
            head, folder = heads[path]
            toc.append(f"- [{head}](chat/{path}) (folder [`{folder}/`](chat/{folder}/))\n")
        if level == 2:
            toc.append(f"- [{title}](chat/{path})\n")
        else:
            toc.append(f"  - [{title}](chat/{path}#{anchor(title)})\n")
        if level == 2 and "/" not in path:
            body = (out_dir / path).read_text().splitlines()
            for l in body:
                if l.startswith("### "):
                    t = l[4:].strip()
                    toc.append(f"  - [{t}](chat/{path}#{anchor(t)})\n")
    note = (
        "The specification is split into one file per part in [`chat/`](chat/). Section numbers\n"
        "are stable: \"§4.3\" means the same section wherever it is cited. New sections go in\n"
        "the file of their part (or a new file in the part's folder) and get a line here.\n\n"
    )
    src.write_text("".join(preamble).rstrip("\n") + "\n\n" + note + "".join(toc))
    print(f"{len(parts)} parts written to {out_dir}")


if __name__ == "__main__":
    main()
