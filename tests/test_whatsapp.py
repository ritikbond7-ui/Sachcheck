# SachCheck WhatsApp blueprint — local tests (koi asli Meta call NAHI hota).
# Signature verification, dedupe, background processing, image routing.
# Chalane ke liye:  python -m pytest tests/test_whatsapp.py -q

import hashlib
import hmac
import io
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

os.environ["WHATSAPP_VERIFY_TOKEN"] = "test-verify-token"
os.environ["WHATSAPP_TOKEN"] = "dummy-token"
os.environ["WHATSAPP_PHONE_ID"] = "1234567890"
os.environ["WHATSAPP_APP_SECRET"] = "test-app-secret"
os.environ.pop("GEMINI_API_KEY", None)  # forensic-only mode — deterministic

import requests  # noqa: E402
import whatsapp  # noqa: E402
import app as sach  # noqa: E402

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


sent_messages = []


def fake_post(url, headers=None, json=None, timeout=None):
    sent_messages.append({"url": url, "json": json})
    return FakeResp(200, json_data={"messages": [{"id": "wamid.OUT"}]})


from PIL import Image as _Img  # noqa: E402
_buf = io.BytesIO()
_Img.new("RGB", (240, 240), (200, 30, 30)).save(_buf, "JPEG")
FAKE_JPEG = _buf.getvalue()


def fake_get(url, headers=None, timeout=None, stream=False):
    if url.endswith("/media123"):
        return FakeResp(200, json_data={"url": "https://fake.example/media.bin"})
    return FakeResp(200, content=FAKE_JPEG)


requests.post = fake_post
requests.get = fake_get

client = sach.app.test_client()


def _sign(body_bytes):
    return "sha256=" + hmac.new(APP_SECRET.encode(), body_bytes, hashlib.sha256).hexdigest()


def _post_payload(payload, sign=True):
    body = json.dumps(payload).encode()
    headers = {"X-Hub-Signature-256": _sign(body)} if sign else {}
    return client.post("/whatsapp/webhook", data=body,
                       content_type="application/json", headers=headers)


def _wait_for_sends(n, timeout=6):
    start = time.time()
    while time.time() - start < timeout:
        if len(sent_messages) >= n:
            return True
        time.sleep(0.1)
    return False


def _text_payload(mid, body_text):
    return {"object": "whatsapp_business_account",
            "entry": [{"id": "WABA1", "changes": [{"field": "messages", "value": {
                "messaging_product": "whatsapp",
                "messages": [{"from": "919999999999", "id": mid,
                              "timestamp": "1733000000", "type": "text",
                              "text": {"body": body_text}}]}}]}]}


SCAM_TEXT = ("Dear customer, your bank account will be blocked today. "
             "Share the OTP sent to your mobile immediately and call our "
             "officer to update your KYC.")


def test_get_verify_ok_and_fail():
    r = client.get("/whatsapp/webhook", query_string={
        "hub.mode": "subscribe", "hub.verify_token": "test-verify-token",
        "hub.challenge": "CHALLENGE-42"})
    assert r.status_code == 200 and r.get_data(as_text=True) == "CHALLENGE-42"
    r = client.get("/whatsapp/webhook", query_string={
        "hub.mode": "subscribe", "hub.verify_token": "galat-token",
        "hub.challenge": "CHALLENGE-42"})
    assert r.status_code == 403


def test_unsigned_post_rejected():
    sent_messages.clear()
    r = _post_payload(_text_payload("wamid.NOSIG", SCAM_TEXT), sign=False)
    assert r.status_code == 403
    time.sleep(0.5)
    assert len(sent_messages) == 0  # nakli webhook se koi reply NAHI gaya


def test_text_scam_reply_not_green():
    sent_messages.clear()
    r = _post_payload(_text_payload("wamid.IN1", SCAM_TEXT))
    assert r.status_code == 200
    assert _wait_for_sends(1)
    body = sent_messages[0]["json"]["text"]["body"]
    expected = sach.sandesh_jaanch(SCAM_TEXT)
    assert expected["score"] < 50
    assert "🟢" not in body
    assert "Trustworthy" not in body or "Not Trustworthy" in body
    assert "OTP" in body  # sanket reply me gaya


def test_duplicate_message_id_no_duplicate_reply():
    sent_messages.clear()
    payload = _text_payload("wamid.DUP1", SCAM_TEXT)
    assert _post_payload(payload).status_code == 200
    assert _wait_for_sends(1)
    assert _post_payload(payload).status_code == 200  # Meta ka retry
    time.sleep(1.0)
    assert len(sent_messages) == 1  # dusri baar reply NAHI gaya


def test_clean_message_reply_is_unknown():
    sent_messages.clear()
    clean = "Kal shaam ko sab dost ghar par milte hain, khana saath khayenge."
    r = _post_payload(_text_payload("wamid.CLEAN1", clean))
    assert r.status_code == 200
    assert _wait_for_sends(1)
    body = sent_messages[0]["json"]["text"]["body"]
    assert "Unknown" in body
    assert "🟢" not in body


def test_image_routed_and_replied():
    sent_messages.clear()
    payload = {"object": "whatsapp_business_account",
               "entry": [{"id": "WABA1", "changes": [{"field": "messages", "value": {
                   "messaging_product": "whatsapp",
                   "messages": [{"from": "919999999999", "id": "wamid.IN2",
                                 "timestamp": "1733000001", "type": "image",
                                 "image": {"id": "media123", "mime_type": "image/jpeg",
                                           "sha256": "abc"}}]}}]}]}
    r = _post_payload(payload)
    assert r.status_code == 200
    assert _wait_for_sends(1)
    body = sent_messages[0]["json"]["text"]["body"]
    assert "Verdict" in body
    # Normal photo ko UPI wala 'UTR missing' jurmana NAHI milna chahiye
    assert "UTR" not in body


def test_send_text_without_env_is_false_not_crash():
    saved = {k: os.environ.pop(k) for k in ("WHATSAPP_TOKEN", "WHATSAPP_PHONE_ID")}
    try:
        assert whatsapp.send_text("919999999999", "hello") is False
    finally:
        os.environ.update(saved)


def test_home_page_alive():
    r = client.get("/")
    assert r.status_code == 200
