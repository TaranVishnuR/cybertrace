from cybertrace.entities import extract_entities, normalize_phone

REVIEW_TEXT = ("Pay to fraud@okaxis or call +91 98765 43210, see https://evil.test/kyc. "
               "IP 10.1.2.3, a/c 123456789012")


def _types(text):
    return {(e.type, e.value) for e in extract_entities(text)}


def test_review_sentence_finds_all_five():
    assert _types(REVIEW_TEXT) == {
        ("upi", "fraud@okaxis"),
        ("phone", "+919876543210"),
        ("url", "https://evil.test/kyc"),   # no trailing full stop
        ("ipv4", "10.1.2.3"),
        ("account", "123456789012"),
    }


def test_offsets_point_at_the_raw_text():
    for e in extract_entities(REVIEW_TEXT):
        assert REVIEW_TEXT[e.start:e.end] == e.raw


def test_email_is_not_reported_as_upi_and_vice_versa():
    found = _types("Mail support@gmail.com or pay me@ybl.")
    assert ("email", "support@gmail.com") in found
    assert ("upi", "me@ybl") in found
    assert not any(t == "upi" and "gmail" in v for t, v in found)


def test_unknown_handle_is_not_upi():
    assert not any(t == "upi" for t, _ in _types("ping user@randomword now"))


def test_email_inside_url_not_double_counted():
    found = extract_entities("open https://x.test/login?u=a@b.com now")
    assert [e.type for e in found] == ["url"]


def test_phone_formats_normalise_equal():
    for raw in ["9876543210", "+91 98765 43210", "+91-9876543210", "09876543210", "0091 9876543210"]:
        assert normalize_phone(raw) == "+919876543210", raw


def test_long_numbers_without_context_are_not_accounts():
    assert not any(t == "account" for t, _ in _types("ref 123456789012 done"))


def test_masked_account_and_ifsc():
    found = _types("Rs 5000 debited from A/c XX1234 to SBIN0001234")
    assert ("account", "XX1234") in found
    assert ("ifsc", "SBIN0001234") in found


def test_invalid_ip_rejected():
    assert not any(t == "ipv4" for t, _ in _types("version 300.1.2.3 and 1.2.3.4.5"))


def test_sha256_detected():
    h = "a" * 63 + "b"
    assert ("sha256", h) in _types(f"hash {h}")
