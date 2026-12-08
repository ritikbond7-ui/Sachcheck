# SachCheck — core logic unit tests: band mapping, severity caps,
# link checker (allowlist / lookalike / shortener), filename suraksha,
# Gemini jawab validation (mocked values).

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.pop("GEMINI_API_KEY", None)

import app as sach  # noqa: E402


# ---------------------------------------------------------------- band
def test_band_mapping():
    assert sach.band(90) == "Trustworthy"
    assert sach.band(55) == "Suspicious"
    assert sach.band(20) == "Not Trustworthy"
    assert sach.band(90, unknown=True).startswith("Unknown")
    assert sach.rang(90, unknown=True) == "grey"
    assert sach.rang(90) == "green"


def test_severity_caps():
    assert sach._severity_cap(35) == 30
    assert sach._severity_cap(30) == 30
    assert sach._severity_cap(25) == 35
    assert sach._severity_cap(15) == 49
    assert sach._severity_cap(10) == 55
    assert sach._severity_cap(0) == 100


# ---------------------------------------------------------------- links
def test_official_domain_no_penalty():
    flags, points, sev = sach.link_check("Balance dekho https://www.onlinesbi.sbi par")
    assert flags == [] and points == 0 and sev == 0
    flags, points, sev = sach.link_check("Result: https://results.cbse.gov.in dekho")
    assert points == 0


def test_lookalike_domain_strong_penalty():
    flags, points, sev = sach.link_check("Verify now at hdfcbnk-secure.com please")
    assert sev >= 30 and points >= 30
    assert any("LOOKALIKE" in t for t, _ in flags)
    flags, points, sev = sach.link_check("Login at hdfcbank.com.evil.ru fast")
    assert sev >= 30


def test_shortener_penalty():
    flags, points, sev = sach.link_check("Claim here: bit.ly/xyz123")
    assert sev == 15 and points == 15


def test_unknown_link_only_mild():
    flags, points, sev = sach.link_check("Photos yahan hain https://some-random-albums.example.com/x")
    # .example.com hamare URL regex me nahi aata; dusra anjaan domain lo
    flags, points, sev = sach.link_check("Dekho https://random-photos-site.com/album")
    assert sev <= 5 and points <= 5


def test_http_bank_link_not_flagged_suspicious_by_default():
    # Purani galti: har http link 'shak wala' — official domain ab saaf hai
    data = sach.sandesh_jaanch("Apna balance https://www.hdfcbank.com par check karo, yahi official site hai.")
    assert data.get("unknown") is True


# ---------------------------------------------------------------- filename
def test_sanitize_blocks_traversal():
    name = sach.sanitize_upload_name("../../evil.txt")
    assert "/" not in name and "\\" not in name
    assert ".." not in name.replace(name.split("_")[0], "")
    name2 = sach.sanitize_upload_name("../../../x.jpg")
    assert os.path.basename(name2) == name2
    assert sach.sanitize_upload_name("") .endswith("upload")
    assert sach.sanitize_upload_name("photo.jpg") != sach.sanitize_upload_name("photo.jpg")  # uuid prefix alag


# ---------------------------------------------------------------- gemini validation
def test_coerce_score():
    assert sach._coerce_score("72") == 72
    assert sach._coerce_score(250) == 100
    assert sach._coerce_score(-5) == 0
    assert sach._coerce_score("abc") is None
    assert sach._coerce_score(None) is None
    assert sach._coerce_score(float("nan")) is None


def test_validate_gemini_payload():
    ok = sach.validate_gemini_payload({"score": "85", "flags": ["a"], "summary": "s"})
    assert ok["score"] == 85 and ok["flags"] == ["a"]
    assert sach.validate_gemini_payload({"score": "not-a-number"}) is None
    assert sach.validate_gemini_payload({"visual_score": 300}, "visual_score")["visual_score"] == 100
    assert sach.validate_gemini_payload(["not", "a", "dict"]) is None
    ok2 = sach.validate_gemini_payload({"score": 40, "flags": "notalist"})
    assert ok2["flags"] == []


def test_mask_phone():
    import whatsapp
    assert whatsapp.mask_phone("919999999999") == "**********99"
    assert whatsapp.mask_phone("12") == "**"
