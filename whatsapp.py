# SachCheck — WhatsApp integration (WhatsApp Cloud API webhook)
# Ab ye ek Flask BLUEPRINT hai — app.py ise register karta hai, koi
# duplicate app.py copy NAHI hai.
#
# Kaam kya hai: koi bhi aadmi SachCheck ke WhatsApp number par —
#   * scam lagne wala TEXT message bhejega  -> sandesh_jaanch ka verdict reply
#   * PHOTO / UPI screenshot / document bhejega -> PEHLE image type
#     pehchana jata hai (UPI / photo / document), phir usi hisaab ki
#     jaanch hoti hai. Normal photo ko ab "UTR missing" NAHI milta.
#
# Is fix round ke hardening (FIXES.md dekho):
#   * X-Hub-Signature-256 verification (WHATSAPP_APP_SECRET) — nakli
#     webhook POST reject hota hai.
#   * Message-id dedupe (TTL wala) — Meta ke retry par duplicate reply NAHI.
#   * Webhook turant 200 deta hai; jaanch background thread me hoti hai.
#   * Phone number logs me MASKED jata hai (sirf aakhri 2 digit).
#   * Media download par size limit hai.
#
# Saari secret cheezein SIRF environment variables se aati hain:
#   WHATSAPP_VERIFY_TOKEN  — webhook verification ka secret shabd
#   WHATSAPP_TOKEN         — Meta ka access token
#   WHATSAPP_PHONE_ID      — SachCheck ke WhatsApp number ka Phone Number ID
#   WHATSAPP_APP_SECRET    — Meta app secret (signature verification ke liye)
# Koi env var na mile to message bhejna chup-chaap skip ho jata hai (log me
# note ke saath) — app crash NAHI hoti.

import hashlib
import hmac
import os
import logging
import tempfile
import threading
import time

import requests
from flask import Blueprint, request

log = logging.getLogger("sachcheck.whatsapp")

GRAPH_BASE = "https://graph.facebook.com/v21.0"

MIME_EXT = {"image/jpeg": ".jpg", "image/png": ".png", "image/webp": ".webp"}

# Media download ki size seema (default 10 MB)
MEDIA_MAX_BYTES = int(os.environ.get("WHATSAPP_MEDIA_MAX_BYTES", 10 * 1024 * 1024))

whatsapp_bp = Blueprint("whatsapp", __name__)

# app.py ke check-functions yahan diye jate hain (circular import se bachne
# ke liye init_whatsapp se inject hote hain)
_refs = {}


def init_whatsapp(**refs):
    _refs.update(refs)


def _verify_token():
    return os.environ.get("WHATSAPP_VERIFY_TOKEN", "")


def _token():
    return os.environ.get("WHATSAPP_TOKEN", "")


def _phone_id():
    return os.environ.get("WHATSAPP_PHONE_ID", "")


def _app_secret():
    return os.environ.get("WHATSAPP_APP_SECRET", "")


def mask_phone(number):
    """Phone number ko log-safe banao — sirf aakhri 2 digit dikhte hain."""
    n = str(number or "")
    if len(n) <= 2:
        return "**"
    return "*" * (len(n) - 2) + n[-2:]


# ---------------------------------------------------------------- bhejna
def send_text(to, body):
    """Ek WhatsApp text message bhejo. Token/ID na ho to False (crash nahi).
    Log me number hamesha masked jata hai."""
    token, phone_id = _token(), _phone_id()
    if not token or not phone_id:
        log.warning("WHATSAPP_TOKEN / WHATSAPP_PHONE_ID set nahi hai — "
                    "message bhejna skip kiya (to=%s)", mask_phone(to))
        return False
    try:
        resp = requests.post(
            f"{GRAPH_BASE}/{phone_id}/messages",
            headers={"Authorization": f"Bearer {token}",
                     "Content-Type": "application/json"},
            json={"messaging_product": "whatsapp", "to": to,
                  "type": "text", "text": {"body": body}},
            timeout=20,
        )
        if resp.status_code != 200:
            log.warning("WhatsApp send fail (%s) to=%s", resp.status_code, mask_phone(to))
            return False
        return True
    except Exception as e:
        log.warning("WhatsApp send error: %s", e)
        return False


def download_media(media_id):
    """Media id -> download URL -> file ke bytes. Fail ho to None.
    Size limit: MEDIA_MAX_BYTES se badi file download NAHI hoti."""
    token = _token()
    if not token:
        log.warning("WHATSAPP_TOKEN set nahi hai — media download skip kiya")
        return None
    headers = {"Authorization": f"Bearer {token}"}
    try:
        r1 = requests.get(f"{GRAPH_BASE}/{media_id}", headers=headers, timeout=20)
        if r1.status_code != 200:
            log.warning("Media URL fail (%s)", r1.status_code)
            return None
        url = r1.json().get("url")
        if not url:
            return None
        chunks = []
        size = 0
        with requests.get(url, headers=headers, timeout=30, stream=True) as r2:
            if r2.status_code != 200:
                log.warning("Media download fail (%s)", r2.status_code)
                return None
            declared = r2.headers.get("Content-Length")
            if declared and int(declared) > MEDIA_MAX_BYTES:
                log.warning("Media bahut badi hai (%s bytes) — reject", declared)
                return None
            for chunk in r2.iter_content(chunk_size=65536):
                size += len(chunk)
                if size > MEDIA_MAX_BYTES:
                    log.warning("Media size limit cross — download roka")
                    return None
                chunks.append(chunk)
        return b"".join(chunks)
    except Exception as e:
        log.warning("Media download error: %s", e)
        return None


# ---------------------------------------------------------------- verdict
def _band_emoji(score, unknown=False):
    if unknown:
        return "❔"
    if score >= 70:
        return "🟢"
    if score >= 50:
        return "🟠"
    return "🔴"


def text_verdict_reply(data, band_fn):
    """sandesh_jaanch ke result se chhota WhatsApp reply.
    FIX: pattern mile to score pehle hi capped hai; kuch na mile to
    '❔ Unknown' jata hai — '🟢 Trustworthy' ke saath 'OTP mat bhejo'
    wali purani virodhabhasi reply ab NAHI jati."""
    score = data["score"]
    unknown = data.get("unknown", False)
    # Unknown par number NAHI — '?' (round 2: 65/100 dekh kar log
    # 'zyadatar safe' samajh lete the)
    score_txt = "?" if (unknown or score is None) else f"{score}/100"
    lines = ["🔍 *SachCheck — Message Jaanch*",
             f"{_band_emoji(score, unknown)} Verdict: *{band_fn(score, unknown)}* (score {score_txt})"]
    flags = data.get("flags", [])
    if unknown:
        lines.append("Koi jaana-maana scam pattern nahi mila — lekin iska matlab "
                     "message pakka safe hai, ye NAHI hai. Naya scam pehle din "
                     "kisi pattern se nahi pakda jata. Bhejne wale ko alag se "
                     "verify kar lena.")
        for title, detail in flags:
            if title.startswith("ANJAAN LINK"):
                lines.append(f"• *{title}*\n  {detail}")
    else:
        lines.append("*Mile hue sanket:*")
        for title, detail in flags[:2]:
            lines.append(f"• *{title}*\n  {detail}")
        if len(flags) > 2:
            lines.append(f"• …aur {len(flags) - 2} sanket aur mile")
        lines.append("⚠️ Aisi message par paisa/OTP bilkul mat bhejo — pehle bank "
                     "ya police helpline (1930) se verify karo.")
    lines.append("\n— SachCheck · bhejne se pehle, jaanch lo")
    return "\n".join(lines)


def image_verdict_reply(data, signals, band_fn, kind_label="Screenshot"):
    """Image jaanch (UPI/photo/document) ke result se chhota reply."""
    score = data.get("score", 50)
    unknown = data.get("unknown", False)
    score_txt = "?" if unknown else f"{score}/100"
    lines = [f"🔍 *SachCheck — {kind_label} Jaanch*",
             f"{_band_emoji(score, unknown)} Verdict: *{band_fn(score, unknown)}* (score {score_txt})"]
    if data.get("summary"):
        lines.append(data["summary"])
    if unknown:
        lines.append("Is jaanch me koi pakka bura saboot nahi mila — par 'koi sign "
                     "nahi mila' ka matlab 'pakka asli hai' NAHI hota.")
    flags = data.get("flags", [])
    if flags:
        lines.append("*Mile hue sanket:*")
        for f in flags[:3]:
            lines.append(f"• {f}")
        if len(flags) > 3:
            lines.append(f"• …aur {len(flags) - 3} sanket aur mile")
    # photo_forensic ka ek-line saransh (file ke andar ke sanket)
    bits = []
    if signals.get("ai_tag"):
        bits.append("AI generator ka tag mila")
    if signals.get("editing"):
        bits.append("editing software ka tag mila")
    if signals.get("whatsapp"):
        bits.append("ye WhatsApp forward lagti hai")
    if signals.get("camera"):
        bits.append("camera record mila (sirf context — EXIF fake ho sakta hai, ye saboot nahi)")
    if signals.get("c2pa"):
        bits.append("C2PA record mila (sirf maujoodgi — verify nahi hua)")
    if bits:
        lines.append("📁 File check: " + " · ".join(bits))
    if signals.get("whatsapp"):
        lines.append("ℹ️ WhatsApp photo ko compress karke uski metadata hata deta hai, "
                     "isliye ye jaanch thodi simit hai. Behtar jaanch ke liye photo ko "
                     "*Document* ke roop me bhejiye — original file surakshit rahegi.")
    lines.append("\n— SachCheck · bhejne se pehle, jaanch lo")
    return "\n".join(lines)


HELP_REPLY = ("Namaste! 🙏 Main *SachCheck* bot hu.\n"
              "• Koi shak-wala *message* yahan paste kar do — main bata dunga scam hai ya nahi.\n"
              "• Koi *UPI payment screenshot / photo / document* bhej do — main pehle uski type pehchan kar sahi jaanch kar dunga.\n"
              "• Photo ko *Document* karke bhejoge to jaanch aur pakki hogi — WhatsApp warna photo ki metadata hata deta hai.\n"
              "Abhi sirf text aur photo chalta hai.")


# ---------------------------------------------------------------- signature + dedupe
def _signature_ok(raw_body):
    """X-Hub-Signature-256 ki jaanch. Secret set ho to galat/unsigned POST
    reject. Round 2 — FAIL-CLOSED: production (Vercel) par secret set NA
    ho to forged POST bhi reject hoga (pehle bina secret ke nakli POST
    accept ho jata tha aur bot reply bhi kar deta tha). Sirf local dev
    me (VERCEL env na ho) warning ke saath allow hai."""
    secret = _app_secret()
    if not secret:
        if os.environ.get("VERCEL") or os.environ.get("WHATSAPP_REQUIRE_SIGNATURE") == "1":
            log.error("WHATSAPP_APP_SECRET set nahi hai — production me signature fail-closed, POST reject")
            return False
        log.warning("WHATSAPP_APP_SECRET set nahi hai — signature verification SKIP ho rahi hai (sirf local dev ke liye)")
        return True
    sig = request.headers.get("X-Hub-Signature-256", "")
    if not sig.startswith("sha256="):
        return False
    expected = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, sig[len("sha256="):])


_seen_ids = {}
_seen_lock = threading.Lock()
_SEEN_TTL = 3600  # 1 ghanta


def _seen_before(message_id):
    """Ye message pehle SAFALTA se process ho chuka hai? (Sirf check —
    mark NAHI karta.)"""
    if not message_id:
        return False
    now = time.time()
    with _seen_lock:
        expired = [k for k, t in _seen_ids.items() if now - t > _SEEN_TTL]
        for k in expired:
            del _seen_ids[k]
        return message_id in _seen_ids


def _mark_seen(message_id):
    """Message ko tab mark karo jab wo SAFALTA se process ho jaye.
    Round 2 fix: pehle dedupe processing se PEHLE id mark kar deta tha —
    ek baar crash hue message par Meta ka retry bhi swallow ho jata tha
    aur user ko hamesha ke liye silence mil jata tha."""
    if not message_id:
        return
    with _seen_lock:
        _seen_ids[message_id] = time.time()


# ---------------------------------------------------------------- webhook
@whatsapp_bp.route("/whatsapp/webhook", methods=["GET"])
def whatsapp_verify():
    # Meta ka verification handshake — hub.challenge wapas bhejna hota hai
    mode = request.args.get("hub.mode")
    token = request.args.get("hub.verify_token")
    challenge = request.args.get("hub.challenge", "")
    if mode == "subscribe" and _verify_token() and token == _verify_token():
        return challenge, 200
    return "Verification failed", 403


@whatsapp_bp.route("/whatsapp/webhook", methods=["POST"])
def whatsapp_incoming():
    raw = request.get_data(cache=True) or b""
    if not _signature_ok(raw):
        log.warning("Webhook POST reject — signature galat/missing")
        return "Invalid signature", 403
    payload = request.get_json(silent=True) or {}
    # Round 2: Vercel par background thread response ke baad FREEZE ho
    # jata hai — bot ka reply shayad kabhi jata hi NAHI tha. Isiliye
    # Vercel par default SYNC processing hai (WHATSAPP_PROCESS_SYNC=0
    # karke hi background chalu hoga). Dusri jagah background hi rehta
    # hai taaki Meta timeout/retry karke duplicate na bheje;
    # WHATSAPP_PROCESS_SYNC=1 se kahin bhi sync kar sakte ho.
    sync = (os.environ.get("WHATSAPP_PROCESS_SYNC") == "1"
            or (bool(os.environ.get("VERCEL"))
                and os.environ.get("WHATSAPP_PROCESS_SYNC") != "0"))
    if sync:
        _process_payload(payload)
    else:
        threading.Thread(target=_process_payload, args=(payload,),
                         daemon=True).start()
    return "OK", 200


def _process_payload(payload):
    # Round 2: har message ka apna try/except — ek kharab message crash
    # kare to usi payload ke BAAKI users ke message drop NAHI honge.
    # Dedupe mark SAFAL processing ke BAAD lagta hai, taaki crash hue
    # message par Meta ka retry sach me dobara try ho.
    for entry in payload.get("entry", []):
        for change in entry.get("changes", []):
            value = change.get("value", {})
            for msg in value.get("messages", []):
                mid = msg.get("id")
                if _seen_before(mid):
                    continue  # pehle safalta se ho chuka — duplicate NAHI
                try:
                    _handle_message(msg)
                    _mark_seen(mid)
                except Exception as e:
                    log.warning("Message process fail (id=%s): %s — mark NAHI kiya, Meta retry par dobara try hoga", mid, e)


_KIND_LABELS = {"upi": "UPI Screenshot", "photo": "Photo", "document": "Document"}


def _handle_message(msg):
    sandesh_jaanch = _refs["sandesh_jaanch"]
    band = _refs["band"]
    sender = msg.get("from")
    if not sender:
        return
    mtype = msg.get("type")
    if mtype in ("reaction", "ephemeral", "unsupported"):
        # Round 2: emoji reaction / junk event par HELP_REPLY NAHI —
        # chup-chaap ignore karo, ye koi jaanch ki request hi nahi hai.
        return
    if mtype == "text":
        text = (msg.get("text", {}) or {}).get("body", "").strip()
        if len(text) < 10:
            send_text(sender, HELP_REPLY)
            return
        data = sandesh_jaanch(text)
        send_text(sender, text_verdict_reply(data, band))
    elif mtype == "image" or (mtype == "document" and
                              (msg.get("document", {}) or {}).get("mime_type", "").startswith("image/")):
        # Photo seedha aaye ya Document ban kar (original file) — pehle
        # type pehchano, phir sahi jaanch lagao.
        image = msg.get("image", {}) or msg.get("document", {}) or {}
        media_id = image.get("id")
        if not media_id:
            return
        raw = download_media(media_id)
        if raw is None:
            send_text(sender, "Photo download nahi ho payi 😔 Ek baar phir bhej kar dekho.")
            return
        # Round 2: bytes sach me image hain ya nahi, pehle parkho —
        # pehle non-image bytes par bhi "Unknown 60/100" jaisa verdict
        # chala jata tha.
        try:
            import io as _io
            from PIL import Image as _PILImage
            with _PILImage.open(_io.BytesIO(raw)) as _im:
                _im.verify()
        except Exception:
            send_text(sender, "Ye file ek sahi image nahi lagti 😔 Kripya photo ya screenshot dobara bhejiye.")
            return
        ext = MIME_EXT.get(image.get("mime_type", ""), ".jpg")
        fname = image.get("filename") or ("whatsapp-image" + ext)
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=ext)
        try:
            tmp.write(raw)
            tmp.close()
            kind = _refs["classify_image_type"](tmp.name, filename=fname)
            signals = _refs["photo_forensic"](tmp.name, filename=fname)
            if kind == "upi":
                data, _diff, err = _refs["upi_jaanch"](tmp.name, filename=fname)
                if err:
                    send_text(sender, "Is screenshot ki jaanch nahi ho payi 😔 Thodi der baad phir try karo.")
                    return
            elif kind == "document":
                score, flags, _anomaly, _diff, unknown = _refs["kaagaz_jaanch"](tmp.name)
                data = {"score": score,
                        "flags": [name for name, _p in flags],
                        "summary": None, "unknown": unknown}
            else:  # photo
                data, err = _refs["chehra_jaanch"](tmp.name, filename=fname)
                if err:
                    # Gemini uplabdh nahi — forensic-only imaandar verdict
                    data = _refs["photo_forensic_verdict"](tmp.name, filename=fname)
            send_text(sender, image_verdict_reply(data, signals, band,
                                                  kind_label=_KIND_LABELS.get(kind, "Photo")))
        finally:
            try:
                os.unlink(tmp.name)
            except OSError:
                pass
    else:
        # audio/video/sticker ya bina-photo wala document — abhi supported nahi
        send_text(sender, HELP_REPLY)
