from pathlib import Path
import fitz, pytesseract
from PIL import Image

# Entity extraction moved to cybertrace.entities (normalised values + offsets).
# Re-exported here so adapter code can keep importing it from this module.
# It now returns list[Entity] instead of {"urls": [...], "emails": [...]}.
from cybertrace.entities import extract_entities  # noqa: F401


def extract_text(path):
    p=Path(path); ext=p.suffix.lower()
    if ext==".pdf":
        with fitz.open(p) as pdf: return "\n".join(pg.get_text() for pg in pdf)
    if ext in {".png",".jpg",".jpeg"}: return pytesseract.image_to_string(Image.open(p))
    if ext in {".txt",".eml"}: return p.read_text(encoding="utf-8",errors="replace")
    raise ValueError(f"Unsupported: {ext}")
