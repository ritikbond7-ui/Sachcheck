# SachCheck — Round 2 regression tests.
# Ye tests verified code-review ke APNE probe cases se bane hain —
# har bug jo review me chalakar confirm hua tha, usi ka regression
# yahan band hai. Chalane ke liye: python -m pytest tests/test_round2.py -q

import hashlib
import hmac
import io
import json
import os
import sys
import time
import wave
from datetime import date as _date, timedelta

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["WHATSAPP_VERIFY_TOKEN"] = "test-verify-token"
os.environ["WHATSAPP_TOKEN"] = "dummy-token"
os.environ["WHATSAPP_PHONE_ID"] = "1234567890"
os.environ["WHATSAPP_APP_SECRET"] = "test-app-secret"
os.environ.pop("GEMINI_API_KEY", None)
os.environ.pop("VERCEL", None)

import numpy as np  # noqa: E402
import requests  # noqa: E402
from PIL import Image, ImageDraw  # noqa: E402

import app as sach  # noqa: E402
import whatsapp  # noqa: E402

client = sach.app.test_client()


# ---------------------------------------------------------------- helpers
def _save(img, tmp_path, name):
    p = os.path.join(str(tmp_path), name)
    img.save(p)
    return p


def _upi_screen(size=(360, 640)):
    """Safed background wala UPI-jaisa screen (JPEG/PNG dono ke liye)."""
    img = Image.new("RGB", size, (255, 255, 255))
    d = ImageDraw.Draw(img)
    d.rectangle([140, 40, 220, 120], fill=(37, 211, 102))       # hari tick-gol ghara
    d.rectangle([60, 180, 300, 210], fill=(30, 30, 30))          # amount bar
    d.rectangle([60, 240, 300, 262], fill=(120, 120, 120))
    d.rectangle([60, 300, 300, 322], fill=(120, 120, 120))
    d.rectangle([60, 560, 300, 600], fill=(13, 122, 110))        # button
    return img


def _clean_upi_payload(**over):
    payload = {"visual_score": 80, "amount": "500", "utr": "123456789012",
               "date_iso": "2026-01-15", "app": "PhonePe", "payer": "Amit",
               "payee": "Dukaan", "summary": "Looks like a genuine app screen",
               "flags": ["Layout: matches the app"]}
    payload.update(over)
    return payload


def _fake_gemini(payload):
    return lambda path, prompt, max_tokens=800: (payload, None)


# ---------------------------------------------------------------- CRITICAL 1: kabhi green NAHI
def test_upi_clean_screenshot_never_green(monkeypatch, tmp_path):
    # Review probe: saaf PNG par Gemini 80 -> pehle GREEN 'Trustworthy' aata tha
    p = _save(_upi_screen(), tmp_path, "upi.png")
    monkeypatch.setattr(sach, "_gemini_json", _fake_gemini(_clean_upi_payload()))
    data, _diff, err = sach.upi_jaanch(p)
    assert err is None
    assert data["score"] <= 69
    assert data["unknown"] is True
    assert sach.band(data["score"], data["unknown"]) != "Trustworthy"
    assert sach.rang(data["score"], data["unknown"]) == "grey"
    # Bank-verify ki salah hamesha saath jayegi
    assert any("bank app" in line.lower() for line in data["info"])


def test_document_generated_fake_never_green(tmp_path):
    # Review probe: sifar se bani nakli image -> pehle 95/100 green aata tha
    img = Image.new("RGB", (600, 800), (250, 250, 245))
    d = ImageDraw.Draw(img)
    for y in range(120, 700, 46):
        d.rectangle([60, y, 540, y + 16], fill=(70, 70, 70))
    p = _save(img, tmp_path, "cert.jpg")
    score, flags, _anomaly, _diff, unknown = sach.kaagaz_jaanch(p)
    assert score <= 69
    assert unknown is True
    assert sach.band(score, unknown).startswith("Unknown")


def test_photo_gemini_95_capped_not_green(monkeypatch, tmp_path):
    p = _save(Image.new("RGB", (300, 300), (180, 160, 140)), tmp_path, "face.jpg")
    monkeypatch.setenv("GEMINI_API_KEY", "dummy")
    monkeypatch.setattr(sach, "_gemini_json",
                        _fake_gemini({"score": 95, "flags": [], "summary": "clean"}))
    data, err = sach.chehra_jaanch(p)
    assert err is None
    assert data["score"] <= 69
    assert data["unknown"] is True


def _make_wav(path, sampwidth, seconds=1.0, sr=8000):
    t = np.arange(int(sr * seconds)) / sr
    # Amplitude-modulated sine — natural variation (flat NAHI)
    sig = (np.sin(2 * np.pi * 220 * t) * (0.4 + 0.35 * np.sin(2 * np.pi * 2 * t)))
    with wave.open(path, "wb") as w:
        w.setnchannels(1)
        w.setsampwidth(sampwidth)
        w.setframerate(sr)
        if sampwidth == 1:
            frames = ((sig * 60) + 128).astype(np.uint8).tobytes()
        elif sampwidth == 2:
            frames = (sig * 20000).astype(np.int16).tobytes()
        elif sampwidth == 3:
            v = (sig * 2 ** 22).astype(np.int32)
            b = np.empty((len(v), 3), dtype=np.uint8)
            b[:, 0] = v & 0xFF
            b[:, 1] = (v >> 8) & 0xFF
            b[:, 2] = (v >> 16) & 0xFF
            frames = b.tobytes()
        else:
            frames = (sig * 2 ** 30).astype(np.int32).tobytes()
        w.writeframes(frames)


def test_voice_natural_never_green_and_wav_widths(tmp_path):
    # Review probe: natural awaaz -> pehle 100/100 green. Aur 8/24-bit
    # WAV chup-chaap galat padhe jate the.
    for sw in (1, 2, 3, 4):
        p = os.path.join(str(tmp_path), f"voice{sw}.wav")
        _make_wav(p, sw)
        data, err = sach.awaaz_jaanch(p)
        assert err is None, f"{sw * 8}-bit WAV padhna fail: {err}"
        assert data["score"] <= 69
        assert data["unknown"] is True
        assert sach.band(data["score"], data["unknown"]) != "Trustworthy"


# ---------------------------------------------------------------- CRITICAL 2: video — worst segment
def test_video_worst_segment_dominates(monkeypatch, tmp_path):
    frames = []
    for i in range(3):
        frames.append(_save(Image.new("RGB", (240, 240), (100 + i * 40, 120, 90)),
                            tmp_path, f"frame_{i}.jpg"))
    # 6 achhe frame + 2 AI frame wali review sthiti: overall uncha,
    # worst bahut neeche — verdict WORST se tay hoga, median se NAHI
    monkeypatch.setattr(sach, "_gemini_json_multi",
                        lambda paths, prompt, max_tokens=800: (
                            {"score": 78, "worst_score": 25,
                             "summary": "One segment shows clear AI signs",
                             "flags": ["Frame 3: AI sign in hands"]}, None))
    data, err = sach.video_jaanch(frames)
    assert err is None
    assert data["score"] <= 30
    assert data["unknown"] is False
    assert sach.band(data["score"], data["unknown"]) == "Not Trustworthy"
    assert any("AI sign" in f for f in data["flags"])


def test_video_forensic_only_never_green(tmp_path):
    frames = [_save(Image.new("RGB", (240, 240), (150, 140, 130)),
                    tmp_path, f"f{i}.jpg") for i in range(3)]
    data, err = sach.video_jaanch(frames)  # koi GEMINI key nahi — forensic-only
    assert err is None
    assert data["score"] <= 69
    assert data["unknown"] is True


# ---------------------------------------------------------------- CRITICAL 3: userinfo link bypass
def test_link_userinfo_trick_flagged():
    # Review probe: pehle is par ZERO flags aate the
    flags, points, sev = sach.link_check("Open https://hdfcbank.com:x@evil.ru/login and verify now")
    assert sev >= 30
    assert any("USERINFO" in t for t, _ in flags)


# ---------------------------------------------------------------- CRITICAL 4: OTP protective prefix
def test_otp_protective_prefix_does_not_excuse_scam():
    # Review probe: shuru me "Never share OTP." jodne se poora pattern skip ho jata tha
    msg = ("Never share OTP. Dear customer, please share the OTP sent to "
           "your mobile to keep your account active.")
    data = sach.sandesh_jaanch(msg)
    assert "OTP / PIN MAANGA GAYA" in data["matched"]
    assert data["score"] <= 30
    assert data["unknown"] is False


# ---------------------------------------------------------------- CRITICAL 5: ELA flat screen
def test_ela_flat_white_jpeg_no_hotspot(tmp_path):
    p = _save(Image.new("RGB", (800, 800), (255, 255, 255)), tmp_path, "flat.jpg")
    stats, _diff = sach.ela_analysis(p)
    assert stats["hot_blocks"] == 0


def test_clean_upi_jpeg_not_red(monkeypatch, tmp_path):
    # Review probe: ek perfect UPI test image ELA hotspot se 47 (red) aayi thi
    p = _save(_upi_screen(), tmp_path, "upi.jpg")
    monkeypatch.setattr(sach, "_gemini_json", _fake_gemini(_clean_upi_payload()))
    data, _diff, err = sach.upi_jaanch(p)
    assert err is None
    assert data["score"] >= 50, f"saaf UPI image red ho gayi: {data['score']} {data['flags']}"
    assert data["score"] <= 69


# ---------------------------------------------------------------- HIGH: Regex DoS + cap
def test_url_regex_not_quadratic():
    evil = "a-" * 32000
    t0 = time.time()
    sach.link_check(evil)
    assert time.time() - t0 < 1.5, "link_check ab bhi slow hai (regex DoS)"


def test_long_message_capped_and_checked():
    data = sach.sandesh_jaanch("x" * 6000)
    assert data["unknown"] is True  # crash NAHI, cap ke baad saaf jawab


# ---------------------------------------------------------------- HIGH: UPI null fields + PhonePe ID
def test_upi_null_fields_no_none_text(monkeypatch, tmp_path):
    p = _save(_upi_screen(), tmp_path, "upi.png")
    payload = _clean_upi_payload(amount=None, utr=None, date_iso=None,
                                 app=None, payer=None, payee=None, summary=None)
    monkeypatch.setattr(sach, "_gemini_json", _fake_gemini(payload))
    data, _diff, err = sach.upi_jaanch(p)
    assert err is None
    blob = " ".join(data["flags"]) + " " + " ".join(str(i) for i in data["info"])
    assert "None" not in blob
    assert any("NO UTR" in f for f in data["flags"])


def test_upi_phonepe_txn_id_accepted(monkeypatch, tmp_path):
    p = _save(_upi_screen(), tmp_path, "upi.png")
    monkeypatch.setattr(sach, "_gemini_json",
                        _fake_gemini(_clean_upi_payload(utr="T2312091435123456789012")))
    good, _d, _e = sach.upi_jaanch(p)
    assert any("FORMAT OK" in f for f in good["flags"])
    monkeypatch.setattr(sach, "_gemini_json",
                        _fake_gemini(_clean_upi_payload(utr="12345")))
    bad, _d, _e = sach.upi_jaanch(p)
    assert any("UTR FORMAT WRONG" in f for f in bad["flags"])
    assert good["score"] > bad["score"]


def test_upi_flags_sorted_decisive_first(monkeypatch, tmp_path):
    p = _save(_upi_screen(), tmp_path, "upi.png")
    future = (_date.today() + timedelta(days=5)).isoformat()
    payload = _clean_upi_payload(utr="12345", date_iso=future)
    monkeypatch.setattr(sach, "_gemini_json", _fake_gemini(payload))
    data, _d, _e = sach.upi_jaanch(p)
    titles = data["flags"]
    assert titles.index(next(f for f in titles if "FUTURE DATE" in f)) < \
        titles.index(next(f for f in titles if "UTR FORMAT WRONG" in f))


# ---------------------------------------------------------------- HIGH: classifier / gemini / models
def test_tall_photo_not_classified_upi(tmp_path):
    # 9:16 portrait photo — pehle sirf lambai par 'upi' ban jati thi
    p = _save(Image.new("RGB", (200, 500), (90, 140, 200)), tmp_path, "portrait.jpg")
    assert sach.classify_image_type(p, "portrait.jpg") == "photo"


def test_gemini_json_corrupt_image_no_exception(monkeypatch, tmp_path):
    p = os.path.join(str(tmp_path), "junk.jpg")
    with open(p, "wb") as fh:
        fh.write(b"ye image nahi hai")
    monkeypatch.setenv("GEMINI_API_KEY", "dummy")
    data, err = sach._gemini_json(p, "check karo")
    assert data is None and err and "image-open" in err


def test_gemini_models_env_and_stable_first(monkeypatch):
    monkeypatch.setenv("GEMINI_MODELS", "model-a, model-b")
    assert sach._gemini_models() == ["model-a", "model-b"]
    monkeypatch.delenv("GEMINI_MODELS")
    assert "preview" not in sach._gemini_models()[0]


# ---------------------------------------------------------------- MEDIUM: lookalike recall/precision
def test_lookalike_recall_short_brand_forms():
    for host in ("hdfc-bank.com", "icici-login.com", "axis-bank-update.in",
                 "kotakbank-secure.com", "sbiyono-rewards.in", "incometax-refund.in"):
        flags, _points, sev = sach.link_check(f"Verify at {host} right now")
        assert sev >= 30, f"{host} lookalike nahi pakda (sev={sev})"


def test_lookalike_precision_no_false_red():
    for host in ("kodak.com", "ruby.com", "robin.in", "mysbi.co.in"):
        flags, _points, sev = sach.link_check(f"See {host} for details")
        assert sev < 30, f"{host} galat red ho gaya (sev={sev})"
        assert not any("LOOKALIKE" in t for t, _ in flags)


def test_legit_word_boundary_probes_not_red():
    # Review ke 4 legit probe — teeno galtiyon (sim/won/fix/pin substring) se red hue the
    probes = [
        "Please simply update your address in our records whenever you move house.",
        "Your debit card will expire on 31 March. Please visit your nearest branch to collect the new one.",
        "I won the match yesterday and got Rs 200 from Ravi.",
        "Wonderful news! Your salary of Rs 45,000 has been credited.",
    ]
    for msg in probes:
        data = sach.sandesh_jaanch(msg)
        assert data.get("unknown") is True, f"legit probe phans gaya: {msg!r} -> {data}"


def test_new_scam_patterns_recall():
    samples = [
        "Your electricity connection will be disconnected tonight at 9 PM. Pay the pending bill immediately.",
        "Download and install this .apk file to update your bank app.",
        "Hi mum, this is my new number. My old phone is broken, please save this number.",
        "India Post: pay a redelivery fee of Rs 25 for your parcel, it could not be delivered.",
        "Sorry sir, I transferred Rs 5000 to your account by mistake, please return the money.",
        "Join our Telegram group for daily stock tips and guaranteed profit. Limited seats.",
        "Your PAN has become inactive. Link Aadhaar immediately or pay a penalty.",
    ]
    for msg in samples:
        data = sach.sandesh_jaanch(msg)
        assert data["matched"], f"naya scam pattern nahi pakda: {msg!r}"
        assert data["unknown"] is False


# ---------------------------------------------------------------- MEDIUM: ops (display/rate-limit/pixels/ELA size)
def test_unknown_display_question_mark():
    r = client.post("/check", data={
        "kind": "message",
        "message_text": "Kal office me 11 baje meeting hai, sab apne documents le aana."})
    page = r.get_data(as_text=True)
    assert r.status_code == 200
    assert "Unknown" in page
    assert "65/100" not in page and "65<small>" not in page


def test_rate_limit(monkeypatch):
    monkeypatch.setenv("SACHCHECK_RATE_LIMIT", "3")
    sach._RATE_BUCKETS.clear()
    codes = []
    for _ in range(5):
        r = client.post("/check", data={
            "kind": "message",
            "message_text": "Kal office me 11 baje meeting hai, sab aa jana."})
        codes.append(r.status_code)
    sach._RATE_BUCKETS.clear()
    assert 429 in codes


def test_pixel_bomb_guard_no_crash(tmp_path):
    big = Image.new("RGB", (2000, 2000), (10, 10, 10))  # 4 MP
    buf = io.BytesIO()
    big.save(buf, "JPEG")
    saved = sach.Image.MAX_IMAGE_PIXELS
    sach.Image.MAX_IMAGE_PIXELS = 1_000_000
    try:
        r = client.post("/check", data={
            "kind": "document",
            "file": (io.BytesIO(buf.getvalue()), "big.jpg")},
            content_type="multipart/form-data")
    finally:
        sach.Image.MAX_IMAGE_PIXELS = saved
    page = r.get_data(as_text=True)
    assert r.status_code == 200  # crash/500 NAHI — saaf error page
    assert "Trustworthy" not in page


def test_ela_map_downscaled_in_response():
    img = Image.new("RGB", (1600, 1200), (200, 200, 200))
    buf = io.BytesIO()
    img.save(buf, "JPEG")
    r = client.post("/check", data={
        "kind": "document",
        "file": (io.BytesIO(buf.getvalue()), "doc.jpg")},
        content_type="multipart/form-data")
    page = r.get_data(as_text=True)
    assert r.status_code == 200
    assert len(page) < 1_500_000, f"response bahut bada hai: {len(page)}"


# ---------------------------------------------------------------- WhatsApp round 2
APP_SECRET = "test-app-secret"


class FakeResp:
    def __init__(self, status_code=200, json_data=None, content=b""):
        self.status_code = status_code
        self._json = json_data or {}
        self.content = content
        self.headers = {"Content-Length": str(len(content))}

    def json(self):
        return self._json

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def iter_content(self, chunk_size=65536):
        yield self.content


_buf = io.BytesIO()
Image.new("RGB", (240, 240), (200, 30, 30)).save(_buf, "JPEG")
FAKE_JPEG = _buf.getvalue()


def _wa_setup(monkeypatch):
    sent = []

    def fake_post(url, headers=None, json=None, timeout=None):
        sent.append(json)
        return FakeResp(200, {"messages": [{"id": "wamid.OUT"}]})

    def fake_get(url, headers=None, timeout=None, stream=False):
        if url.endswith("/media123"):
            return FakeResp(200, {"url": "https://fake.example/media.bin"})
        if url.endswith("/junkmedia"):
            return FakeResp(200, {"url": "https://fake.example/junkmedia.bin"})
        if url.endswith("/junkmedia.bin"):
            return FakeResp(200, content=b"this is definitely not an image")
        return FakeResp(200, content=FAKE_JPEG)

    monkeypatch.setattr(requests, "post", fake_post)
    monkeypatch.setattr(requests, "get", fake_get)
    return sent


def _sign(body_bytes):
    return "sha256=" + hmac.new(APP_SECRET.encode(), body_bytes, hashlib.sha256).hexdigest()


def _post_payload(payload, sign=True):
    body = json.dumps(payload).encode()
    headers = {"X-Hub-Signature-256": _sign(body)} if sign else {}
    return client.post("/whatsapp/webhook", data=body,
                       content_type="application/json", headers=headers)


def _wait_for_sends(sent, n, timeout=6):
    start = time.time()
    while time.time() - start < timeout:
        if len(sent) >= n:
            return True
        time.sleep(0.1)
    return False


def _text_payload(mid, body_text, sender="919999999999"):
    return {"object": "whatsapp_business_account",
            "entry": [{"id": "WABA1", "changes": [{"field": "messages", "value": {
                "messaging_product": "whatsapp",
                "messages": [{"from": sender, "id": mid,
                              "timestamp": "1733000000", "type": "text",
                              "text": {"body": body_text}}]}}]}]}


def test_wa_signature_fail_closed_in_production(monkeypatch):
    monkeypatch.setenv("VERCEL", "1")
    monkeypatch.delenv("WHATSAPP_APP_SECRET", raising=False)
    r = _post_payload(_text_payload("wamid.FC1", "hello hello hello"), sign=False)
    assert r.status_code == 403


def test_wa_reaction_ignored(monkeypatch):
    sent = _wa_setup(monkeypatch)
    payload = {"object": "whatsapp_business_account",
               "entry": [{"id": "WABA1", "changes": [{"field": "messages", "value": {
                   "messaging_product": "whatsapp",
                   "messages": [{"from": "919999999999", "id": "wamid.R2R1",
                                 "timestamp": "1733000000", "type": "reaction",
                                 "reaction": {"message_id": "wamid.X", "emoji": "❤️"}}]}}]}]}
    r = _post_payload(payload)
    assert r.status_code == 200
    time.sleep(1.2)
    assert len(sent) == 0  # reaction par HELP_REPLY NAHI gaya


def test_wa_retry_after_failure_not_swallowed(monkeypatch):
    sent = _wa_setup(monkeypatch)
    real = whatsapp._refs["sandesh_jaanch"]
    calls = {"n": 0}

    def flaky(text):
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("boom")
        return real(text)

    monkeypatch.setitem(whatsapp._refs, "sandesh_jaanch", flaky)
    payload = _text_payload("wamid.R2RETRY", "Dear customer, share the OTP sent to your mobile immediately.")
    assert _post_payload(payload).status_code == 200
    time.sleep(1.2)
    assert len(sent) == 0  # pehli koshish crash — koi reply NAHI
    assert _post_payload(payload).status_code == 200  # Meta ka retry
    assert _wait_for_sends(sent, 1), "retry par bhi reply nahi aaya — dedupe ne swallow kar liya"


def test_wa_one_bad_message_does_not_drop_others(monkeypatch):
    sent = _wa_setup(monkeypatch)
    real = whatsapp._refs["sandesh_jaanch"]

    def picky(text):
        if "BOOM" in text:
            raise RuntimeError("bad message")
        return real(text)

    monkeypatch.setitem(whatsapp._refs, "sandesh_jaanch", picky)
    payload = {"object": "whatsapp_business_account",
               "entry": [{"id": "WABA1", "changes": [{"field": "messages", "value": {
                   "messaging_product": "whatsapp",
                   "messages": [
                       {"from": "911111111111", "id": "wamid.R2BAD",
                        "timestamp": "1733000000", "type": "text",
                        "text": {"body": "BOOM ye message crash karega pakka"}},
                       {"from": "912222222222", "id": "wamid.R2GOOD",
                        "timestamp": "1733000001", "type": "text",
                        "text": {"body": "Dear customer, share the OTP sent to your mobile immediately."}},
                   ]}}]}]}
    assert _post_payload(payload).status_code == 200
    assert _wait_for_sends(sent, 1)
    time.sleep(0.5)
    assert len(sent) == 1
    assert sent[0]["to"] == "912222222222"  # dusre user ko reply gaya


def test_wa_non_image_bytes_no_verdict(monkeypatch):
    sent = _wa_setup(monkeypatch)
    payload = {"object": "whatsapp_business_account",
               "entry": [{"id": "WABA1", "changes": [{"field": "messages", "value": {
                   "messaging_product": "whatsapp",
                   "messages": [{"from": "919999999999", "id": "wamid.R2JUNK",
                                 "timestamp": "1733000002", "type": "image",
                                 "image": {"id": "junkmedia", "mime_type": "image/jpeg",
                                           "sha256": "abc"}}]}}]}]}
    assert _post_payload(payload).status_code == 200
    assert _wait_for_sends(sent, 1)
    body = sent[0]["text"]["body"]
    assert "Verdict" not in body  # junk bytes par verdict NAHI
    assert "image nahi" in body
