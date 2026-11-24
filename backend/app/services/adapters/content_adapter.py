from pathlib import Path
import re, fitz, pytesseract
from PIL import Image
URL = re.compile(r"(?i)\b(?:https?://|www\.)[^\s<>()]+")
EMAIL = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
def extract_text(path):
    p=Path(path); ext=p.suffix.lower()
    if ext==".pdf":
        with fitz.open(p) as pdf: return "\n".join(pg.get_text() for pg in pdf)
    if ext in {".png",".jpg",".jpeg"}: return pytesseract.image_to_string(Image.open(p))
    if ext in {".txt",".eml"}: return p.read_text(encoding="utf-8",errors="replace")
    raise ValueError(f"Unsupported: {ext}")
def extract_entities(text):
    return {"urls":URL.findall(text),"emails":EMAIL.findall(text)}
