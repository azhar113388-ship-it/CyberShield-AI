"""Image helper for CyberShield AI  (put this file next to app.py).

Put your pictures in the `assets/` folder (or next to app.py). Names it looks for:
    logo.png / logo.jpg       -> logo (sidebar + login page)
    banner.png / banner.jpg   -> wide picture (login page + Home Dashboard)
    gallery_1.jpg, gallery_2.png, ...  -> gallery at the bottom of Home

Missing, empty or broken images are skipped silently, so they can never crash the app.
Change IMAGE_DIRS / MAX_BYTES below if you want different folders or a bigger size limit.
"""

from __future__ import annotations

from pathlib import Path

import streamlit as st

ROOT = Path(__file__).resolve().parent
IMAGE_DIRS = [ROOT / "assets", ROOT]      # folders searched, in this order
IMAGE_EXTS = (".png", ".jpg", ".jpeg", ".webp", ".gif")
MAX_BYTES = 8_000_000                     # images bigger than 8 MB are ignored
MAX_GALLERY = 12


def _is_valid_image(path: Path) -> bool:
    try:
        from PIL import Image  # Pillow is installed together with Streamlit

        if not path.is_file() or path.stat().st_size == 0 or path.stat().st_size > MAX_BYTES:
            return False
        with Image.open(path) as img:
            img.verify()
        return True
    except Exception:
        return False


def find_image(stem: str):
    """Return the path of the first valid image named <stem>.<ext>, or None."""
    for folder in IMAGE_DIRS:
        for ext in IMAGE_EXTS:
            for candidate in (folder / f"{stem}{ext}", folder / f"{stem}{ext.upper()}"):
                if _is_valid_image(candidate):
                    return str(candidate)
    return None


def find_gallery_images() -> list[str]:
    found: dict[str, str] = {}
    for folder in IMAGE_DIRS:
        try:
            for path in sorted(folder.glob("gallery_*")):
                if path.suffix.lower() in IMAGE_EXTS and path.name not in found and _is_valid_image(path):
                    found[path.name] = str(path)
        except OSError:
            continue
    return list(found.values())[:MAX_GALLERY]


def show_image(stem: str, width=None) -> bool:
    """Show <stem>.png/jpg/... if it exists. Returns True when an image was shown."""
    path = find_image(stem)
    if not path:
        return False
    try:
        if width:
            st.image(path, width=width)
        else:
            st.image(path, width="stretch")
        return True
    except Exception:
        return False


def show_gallery() -> None:
    """Show every valid gallery_* image in up to 3 columns."""
    images = find_gallery_images()
    if not images:
        return
    st.markdown("### 📷 Gallery")
    cols = st.columns(min(3, len(images)))
    for i, path in enumerate(images):
        try:
            cols[i % len(cols)].image(path, width="stretch")
        except Exception:
            continue
