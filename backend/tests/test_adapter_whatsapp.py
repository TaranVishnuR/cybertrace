from datetime import datetime

from cybertrace.adapters import whatsapp
from cybertrace.adapters.common import read_text


def parse_str(tmp_path, content: str, name="WhatsApp Chat with Test.txt", newline="\n"):
    p = tmp_path / name
    p.write_bytes(content.replace("\n", newline).encode("utf-8"))
    return p, whatsapp.parse(p, source_name=name)


def test_android_24h_and_multiline(tmp_path):
    _, evs = parse_str(tmp_path, "30/10/2026, 19:05 - Priya: line one\nline two\n"
                                 "30/10/2026, 19:06 - Priya: next\n")
    assert len(evs) == 2
    assert evs[0].text == "line one\nline two"
    assert evs[0].timestamp == datetime(2026, 10, 30, 19, 5)
    assert evs[0].locator["line_start"] == 1 and evs[0].locator["line_end"] == 2
    assert evs[0].time_precision == "minute"


def test_android_12h_with_narrow_nbsp_and_dots(tmp_path):
    _, evs = parse_str(tmp_path, "30/10/26, 7:05 pm - A: hi\n30/10/26, 12:10 a.m. - A: late\n")
    assert evs[0].timestamp == datetime(2026, 10, 30, 19, 5)
    assert evs[1].timestamp == datetime(2026, 10, 30, 0, 10)


def test_month_first_detected(tmp_path):
    _, evs = parse_str(tmp_path, "10/30/26, 7:05 PM - A: hi\n10/31/26, 7:06 PM - A: yo\n")
    assert evs[0].timestamp == datetime(2026, 10, 30, 19, 5)
    assert evs[0].attributes["date_order"] == "mdy"
    assert evs[0].attributes["date_order_assumed"] is False


def test_ambiguous_dates_flagged(tmp_path):
    _, evs = parse_str(tmp_path, "05/10/26, 7:05 pm - A: hi\n06/10/26, 7:06 pm - A: yo\n")
    assert evs[0].timestamp.month == 10  # day-first assumed for Indian exports
    assert evs[0].attributes["date_order_assumed"] is True


def test_ios_crlf_seconds_and_marks(tmp_path):
    content = ("[30/10/26, 9:41:03 PM] Ravi: hello\n"
               "‎[30/10/26, 9:43:05 PM] Ravi: ‎image omitted\n"
               "[30/10/26, 9:47:02 PM] Ravi: a\nb\n")
    _, evs = parse_str(tmp_path, content, newline="\r\n")
    assert [e.action for e in evs] == ["message", "media_omitted", "message"]
    assert evs[0].timestamp == datetime(2026, 10, 30, 21, 41, 3)
    assert evs[0].time_precision == "second"
    assert evs[2].text == "a\r\nb"  # exact slice: CRLF kept
    assert evs[0].attributes["export_style"] == "ios"


def test_system_deleted_edited_and_phone_sender(tmp_path):
    content = ("30/10/26, 6:58 pm - Messages and calls are end-to-end encrypted. Tap to learn more.\n"
               "30/10/26, 7:00 pm - +91 70000 12345: This message was deleted\n"
               "30/10/26, 7:01 pm - Me: fixed it <This message was edited>\n")
    _, evs = parse_str(tmp_path, content)
    assert [e.action for e in evs] == ["system", "message_deleted", "message"]
    assert evs[0].actor is None
    assert evs[1].extra_entities[0]["value"] == "+917000012345"
    assert evs[1].extra_entities[0]["field"] == "actor"
    assert evs[2].attributes["edited"] is True


def test_text_is_exact_slice_of_file(tmp_path):
    p, evs = parse_str(tmp_path, "30/10/26, 7:05 pm - A: one\ntwo\n\n30/10/26, 7:06 pm - B: three\n",
                       newline="\r\n")
    text, _ = read_text(p)
    for e in evs:
        assert text[e.locator["text_start"]:e.locator["char_end"]] == e.text


def test_chat_name_from_file_name(tmp_path):
    _, evs = parse_str(tmp_path, "30/10/26, 7:05 pm - A: hi\n", name="WhatsApp Chat with Ravi Kumar.txt")
    assert evs[0].attributes["chat_with"] == "Ravi Kumar"


def test_sniff_rejects_plain_text():
    assert not whatsapp.sniff("just some notes\nwith no timestamps\n")
