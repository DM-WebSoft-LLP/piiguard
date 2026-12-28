from __future__ import annotations

from piiguard import Scrubber, detect, evaluate, luhn_ok
from piiguard.cli import EVAL_CASES


def test_luhn():
    assert luhn_ok("4111 1111 1111 1111")
    assert not luhn_ok("4111 1111 1111 1112")
    assert not luhn_ok("1234")                 # too short


def test_detect_types():
    text = ("Email john.doe@example.com, call +1 415-555-0132. "
            "Card 4111 1111 1111 1111, SSN 123-45-6789. "
            "Server 192.168.1.50, key AKIAIOSFODNN7EXAMPLE.")
    types = {f.type for f in detect(text)}
    for t in ("EMAIL", "PHONE", "CREDIT_CARD", "SSN", "IP", "API_KEY"):
        assert t in types, t


def test_random_digits_not_a_card():
    # 16 digits that fail Luhn must not be flagged as a card.
    assert not any(f.type == "CREDIT_CARD" for f in detect("ref 4111 1111 1111 1112 end"))


def test_redact():
    assert Scrubber(mode="redact").scrub("mail a@b.com").text == "mail [EMAIL]"


def test_mask_keeps_shape():
    out = Scrubber(mode="mask").scrub("a@b.com and 4111 1111 1111 1111")
    assert "@b.com" in out.text
    assert "1111" in out.text and "[EMAIL]" not in out.text


def test_token_roundtrip():
    s = Scrubber(mode="token")
    original = "email john@x.com and john@x.com again, ssn 123-45-6789"
    res = s.scrub(original)
    assert "[EMAIL_1]" in res.text
    # same value reuses the same token
    assert res.text.count("[EMAIL_1]") == 2
    assert Scrubber.restore(res.text, res.mapping) == original


def test_clean_text_has_no_findings():
    assert Scrubber().scrub("The meeting is next Tuesday afternoon.").clean


def test_counts():
    res = Scrubber().scrub("a@b.com c@d.com ssn 123-45-6789")
    assert res.counts["EMAIL"] == 2
    assert res.counts["SSN"] == 1


def test_eval_strong():
    r = evaluate(Scrubber(), EVAL_CASES)
    assert r.detection_rate == 1.0
    assert r.false_positive_rate == 0.0


def test_mac_address():
    res = Scrubber().scrub("device at 01:23:45:67:89:AB on the lan")
    assert res.counts.get("MAC_ADDRESS") == 1


def test_custom_pattern():
    s = Scrubber(extra=[("EMPLOYEE_ID", r"EMP\d{6}")])
    res = s.scrub("ticket from EMP004512 today")
    assert "[EMPLOYEE_ID]" in res.text


def test_result_to_dict_privacy_safe():
    import json

    res = Scrubber(mode="token").scrub("email a@b.com and ssn 123-45-6789")
    d = res.to_dict()
    assert d["counts"]["EMAIL"] == 1 and d["counts"]["SSN"] == 1
    # raw values and mapping must not be present
    assert "a@b.com" not in json.dumps(d)
    assert "123-45-6789" not in json.dumps(d)
