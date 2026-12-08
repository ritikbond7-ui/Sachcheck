# SachCheck — Flask smoke tests (test client):
# scam message, OTP text, non-image file, ../ traversal filename,
# khali filename, badi file, aur upload cleanup.

import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.pop("GEMINI_API_KEY", None)

from PIL import Image  # noqa: E402
import app as sach  # noqa: E402

client = sach.app.test_client()

_buf = io.BytesIO()
Image.new("RGB", (200, 200), (30, 120, 200)).save(_buf, "JPEG")
JPEG_BYTES = _buf.getvalue()


def _post_file(kind, data_bytes, filename):
    return client.post("/check", data={
        "kind": kind,
        "file": (io.BytesIO(data_bytes), filename),
    }, content_type="multipart/form-data")


def test_home_200():
    assert client.get("/").status_code == 200


def test_scam_message_not_trustworthy():
    r = client.post("/check", data={
        "kind": "message",
        "message_text": "Your account will be blocked. Share the OTP immediately to update KYC."})
    page = r.get_data(as_text=True)
    assert r.status_code == 200
    assert "Not Trustworthy" in page


def test_clean_message_is_unknown():
    r = client.post("/check", data={
        "kind": "message",
        "message_text": "Kal office me 11 baje meeting hai, sab apne documents le aana."})
    page = r.get_data(as_text=True)
    assert r.status_code == 200
    assert "Unknown" in page


def test_non_image_file_clean_error_no_500():
    r = _post_file("document", b"ye koi image nahi hai", "note.jpg")
    page = r.get_data(as_text=True)
    assert r.status_code == 200
    assert "not a readable image" in page


def test_wrong_extension_clean_error():
    r = _post_file("photo", JPEG_BYTES, "evil.exe")
    page = r.get_data(as_text=True)
    assert r.status_code == 200
    assert "not supported" in page


def test_empty_filename_no_500():
    r = client.post("/check", data={"kind": "photo",
                                    "file": (io.BytesIO(JPEG_BYTES), "")},
                    content_type="multipart/form-data")
    assert r.status_code == 200
    assert "No file selected" in r.get_data(as_text=True)


def test_traversal_filename_cannot_escape():
    before = set(os.listdir(sach.UPLOAD_BASE)) if os.path.isdir(sach.UPLOAD_BASE) else set()
    r = _post_file("document", JPEG_BYTES, "../../evil.jpg")
    assert r.status_code == 200
    # uploads base ke bahar koi file NAHI bani
    assert not os.path.exists(os.path.join(os.getcwd(), "evil.jpg"))
    assert not os.path.exists(os.path.join(os.path.dirname(os.getcwd()), "evil.jpg"))
    # jaanch ke baad per-request folder saaf — kuch bacha NAHI
    after = set(os.listdir(sach.UPLOAD_BASE)) if os.path.isdir(sach.UPLOAD_BASE) else set()
    assert after == before


def test_upload_deleted_after_check():
    before = set(os.listdir(sach.UPLOAD_BASE)) if os.path.isdir(sach.UPLOAD_BASE) else set()
    r = _post_file("document", JPEG_BYTES, "mera-document.jpg")
    assert r.status_code == 200
    after = set(os.listdir(sach.UPLOAD_BASE)) if os.path.isdir(sach.UPLOAD_BASE) else set()
    assert after == before  # file server par reh NAHI gayi


def test_oversized_file_gets_413_not_500():
    big = b"0" * (sach.MAX_UPLOAD_BYTES + 100_000)
    r = _post_file("document", big, "big.jpg")
    assert r.status_code == 413
    assert "Vercel" in r.get_data(as_text=True)


def test_no_public_uploads_route():
    r = client.get("/uploads/anything.jpg")
    assert r.status_code == 404  # purani public route HATA di gayi
