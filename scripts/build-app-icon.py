#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Harmony contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Rasterises assets/brand/icon-round-small.svg to the 64x64 raw RGBA file the desktop window icon uses
(crates/harmony-desktop/assets/icons/app-icon-64.rgba). Build-time tool, not a project dependency:
  python3 -m venv /tmp/v && /tmp/v/bin/pip install cairosvg pillow
  /tmp/v/bin/python scripts/build-app-icon.py
"""

import io
from pathlib import Path

import cairosvg
from PIL import Image

ROOT = Path(__file__).resolve().parent.parent
png = cairosvg.svg2png(url=str(ROOT / "assets/brand/icon-round-small.svg"), output_width=64, output_height=64)
img = Image.open(io.BytesIO(png)).convert("RGBA")
(ROOT / "crates/harmony-desktop/assets/icons/app-icon-64.rgba").write_bytes(img.tobytes())
