"""Regenerate Android launcher icons from assets/branding/icon-source.png.

Legacy icons use the full artwork; adaptive-icon foregrounds scale the
artwork to 78% inside the 108dp canvas so vital content survives the
adaptive-icon safe-zone crop.

Usage:  pip install Pillow && python3 tools/generate_icons.py
"""
from pathlib import Path

from PIL import Image

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "assets" / "branding" / "icon-source.png"
RES = ROOT / "android" / "app" / "src" / "main" / "res"

LEGACY = {"mipmap-mdpi": 48, "mipmap-hdpi": 72, "mipmap-xhdpi": 96,
          "mipmap-xxhdpi": 144, "mipmap-xxxhdpi": 192}
ADAPTIVE = {"mipmap-mdpi": 108, "mipmap-hdpi": 162, "mipmap-xhdpi": 216,
            "mipmap-xxhdpi": 324, "mipmap-xxxhdpi": 432}


def main() -> None:
    src = Image.open(SRC).convert("RGB")
    for folder, px in LEGACY.items():
        img = src.resize((px, px), Image.LANCZOS)
        img.save(RES / folder / "ic_launcher.png")
        img.save(RES / folder / "ic_launcher_round.png")
    for folder, px in ADAPTIVE.items():
        inner = int(px * 0.78)
        canvas = Image.new("RGBA", (px, px), (4, 21, 46, 255))
        art = src.resize((inner, inner), Image.LANCZOS).convert("RGBA")
        offset = (px - inner) // 2
        canvas.paste(art, (offset, offset), art)
        canvas.save(RES / folder / "ic_launcher_foreground.png")
    print("Icons regenerated from", SRC)


if __name__ == "__main__":
    main()
