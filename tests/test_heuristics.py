from app import heuristics as h


def test_lookalike_bank_link_scores_high():
    text = "DBS: your account will be suspended within 24 hours. Verify now: http://dbs-secure-login.xyz/verify"
    s, reasons = h.score(text, h.extract_urls(text))
    assert s >= 70
    assert any("imitates" in r for r in reasons)


def test_official_domain_not_flagged_as_lookalike():
    assert h.is_official("www.dbs.com.sg")
    assert h.is_official("www.iras.gov.sg")
    assert not h.is_official("dbs.com.sg.verify-login.xyz")


def test_normal_message_scores_low():
    text = "Hey, are we still meeting for dinner at 7pm tomorrow?"
    s, _ = h.score(text, h.extract_urls(text))
    assert s < 20


def test_family_impersonation_and_gift_cards():
    text = "Hi Mum, this is my new number. Can you buy gift cards for me urgently?"
    s, _ = h.score(text, [])
    assert s >= 40


def test_fingerprint_collides_on_variants():
    a = "Your parcel 123456 is held. Pay $2.50 at http://a.xyz/1 to redeliver your package today"
    b = "Your parcel 987654 is held. Pay $3.10 at http://b.top/9 to redeliver your package today"
    assert h.fingerprint(a) == h.fingerprint(b) != ""


def test_registered_domain_two_level():
    assert h.registered_domain("secure.login.dbs.com.sg") == "dbs.com.sg"
    assert h.registered_domain("a.b.example.com") == "example.com"
