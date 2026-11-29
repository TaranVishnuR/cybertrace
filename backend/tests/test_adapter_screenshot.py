from pathlib import Path

import pytest
from PIL import Image

from cybertrace.adapters import screenshot
from cybertrace.adapters.screenshot import _join, fix_ocr_text
from cybertrace.entities import extract_entities

SUITE = Path(__file__).parent / "fixtures/synthetic/suite"
needs_ocr = pytest.mark.skipif(screenshot.unavailable() is not None,
                               reason=screenshot.unavailable() or "")


def test_fix_ocr_text():
    assert fix_ocr_text("pay bill.desk29@ax| and | opened") == "pay bill.desk29@axl and I opened"
    assert fix_ocr_text("score 10|20 ok") == "score 10|20 ok"  # not an identifier: untouched


def test_join_rejoins_wrapped_identifiers_only():
    assert _join(["Update now: https://sbi-", "kyc-verify.test/update?id=1"]) == "Update now: https://sbi-kyc-verify.test/update?id=1"
    assert _join(["pay to kyc.verify@", "ybl now"]) == "pay to kyc.verify@ybl now"
    assert _join(["see https://x.test/a", "next words"]) == "see https://x.test/a next words"
    assert _join(["fee to x@ybl. It", "will be"]) == "fee to x@ybl. It will be"


@needs_ocr
def test_fraud_chat_screenshot():
    path = SUITE / "s06/fraud_chat_screenshot.png"
    evs = screenshot.parse(path)
    assert len(evs) >= 6
    lure = evs[0]
    assert lure.locator["side"] == "left" and lure.timestamp is not None
    assert lure.extra_entities[0]["field"] == "actor" and lure.extra_entities[0]["value"].startswith("+91")
    assert lure.attributes["ocr"]["mean_conf"] > 80
    w, h = Image.open(path).size
    for e in evs:
        x0, y0, x1, y1 = e.locator["bbox"]
        assert 0 <= x0 < x1 <= w and 0 <= y0 < y1 <= h
    assert any(e.locator["side"] == "right" for e in evs)
    assert any(x.type == "upi" for e in evs for x in extract_entities(e.text))


@needs_ocr
def test_small_screenshot_is_enlarged_and_boxes_stay_in_original_pixels(tmp_path):
    src = Image.open(SUITE / "s07/friend_chat_screenshot.png").convert("RGB")
    small = src.resize((int(src.width * 0.45), int(src.height * 0.45)), Image.BILINEAR)
    p = tmp_path / "small.png"
    small.save(p)
    assert screenshot.parse(p, enlarge_below=0) == [] or len(screenshot.parse(p, enlarge_below=0)) < 5
    evs = screenshot.parse(p)
    assert len(evs) >= 4
    assert "enlarged 2x" in evs[0].attributes["ocr"]["preprocess"]
    assert all(e.locator["bbox"][2] <= small.width for e in evs)


@needs_ocr
def test_plain_image_becomes_image_text(tmp_path):
    from PIL import ImageDraw, ImageFont
    img = Image.new("RGB", (900, 200), "white")
    d = ImageDraw.Draw(img)
    try:
        font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 34)
    except OSError:
        font = ImageFont.load_default(size=34)
    d.text((20, 70), "Transfer to mule.acct@ybl today", font=font, fill="black")
    p = tmp_path / "note.png"
    img.save(p)
    (ev,) = screenshot.parse(p)
    assert ev.action == "image_text" and ev.timestamp is None
    assert ("upi", "mule.acct@ybl") in {(x.type, x.value) for x in extract_entities(ev.text)}
