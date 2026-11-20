from flask import Flask, request, render_template, send_from_directory
import os
import io
import base64
import json
import wave
import re
from datetime import date as _date, timedelta
import numpy as np
from PIL import Image, ImageChops
import piexif

app = Flask(__name__)
UPLOAD_FOLDER = "/tmp/uploads" if os.environ.get("VERCEL") else "uploads"
os.makedirs(UPLOAD_FOLDER, exist_ok=True)

def ela_analysis(path, quality=95):
    original = Image.open(path).convert("RGB")
    buffer = io.BytesIO()
    original.save(buffer, "JPEG", quality=quality)
    buffer.seek(0)
    compressed = Image.open(buffer)
    diff_img = ImageChops.difference(original, compressed)
    # Stats ke liye RAW fark (bina x10 saturation ke) — text ke kinare
    # saturated map par galat "hotspot" ban jate the.
    raw = np.array(diff_img.convert("L"), dtype=float)
    diff = diff_img.convert("L").point(lambda x: min(255, x * 10))
    h, w = raw.shape
    bh, bw = h // 10, w // 10
    if bh == 0 or bw == 0:
        return {"median": 0.0, "hot_blocks": 0, "max_z": 0.0, "anomaly": 0.0}, diff
    blocks = []
    for i in range(10):
        for j in range(10):
            block = raw[i*bh:(i+1)*bh, j*bw:(j+1)*bw]
            blocks.append(block.mean())
    blocks = np.array(blocks)
    median = float(np.median(blocks))
    mad = float(np.median(np.abs(blocks - median)))
    sigma = 1.4826 * mad
    if sigma < 1e-6:
        sigma = max(median * 0.25, 1e-6)
    zscores = (blocks - median) / sigma
    hot = int(np.sum(zscores > 6.0))
    max_z = float(np.max(zscores)) if zscores.size else 0.0
    safe_median = median if median != 0 else 1e-6
    anomaly = float(np.max(np.abs(blocks - median)) / safe_median)
    stats = {"median": median, "hot_blocks": hot, "max_z": max_z, "anomaly": anomaly}
    return stats, diff

def metadata_flags(path):
    flags = []
    try:
        exif = piexif.load(path)
        meta = {}
        for ifd in ("0th", "Exif", "GPS"):
            for tag, val in exif.get(ifd, {}).items():
                name = piexif.TAGS.get(ifd, {}).get(tag, {}).get("name", str(tag))
                if isinstance(val, bytes):
                    val = val.decode("utf-8", "ignore")
                meta[name] = str(val)[:80]
        software = meta.get("Software", "")
        if any(s in software for s in ("Photoshop", "GIMP", "Canva", "Picsart", "Snapseed")):
            flags.append((f"EDITING SOFTWARE SIGNATURE: found '{software}'", 20))
        if not meta:
            # Scans, screenshots and WhatsApp photos carry no EXIF at
            # all — that is normal, so no points are deducted for it.
            flags.append(("NO METADATA FOUND: this is normal for scans/WhatsApp photos — no points deducted", 0))
    except Exception:
        flags.append(("COULD NOT READ METADATA — no points deducted for this", 0))
    return flags

AI_TAG_MARKERS = (b"midjourney", b"dall-e", b"dalle", b"stable diffusion",
                  b"adobe firefly", b"openai", b"comfyui", b"automatic1111",
                  b"invokeai", b"ideogram", b"leonardo.ai")
EDIT_SOFTWARE = ("Photoshop", "GIMP", "Canva", "Picsart", "Snapseed", "Lightroom")

def photo_forensic(path, filename=""):
    """Photo ke file-level forensic signals — Gemini ki aankh ke alawa ke saboot.
    ai_tag: file ke andar AI generator ka naam/tag (sabse pakka AI saboot)
    editing: editing software ka tag; camera: asli camera/phone ka EXIF record
    whatsapp: filename se WhatsApp-forward pehchan; c2pa: Content Credentials"""
    signals = {"ai_tag": None, "editing": None, "camera": False,
               "whatsapp": False, "c2pa": False}
    name = (filename or os.path.basename(path or "")).lower()
    if re.search(r"-wa\d{3,}", name) or "whatsapp" in name:
        signals["whatsapp"] = True
    try:
        with open(path, "rb") as fh:
            low = fh.read().lower()
        for marker in AI_TAG_MARKERS:
            if marker in low:
                signals["ai_tag"] = marker.decode("utf-8", "ignore")
                break
        if b"c2pa" in low or b"jumbf" in low or b"content credentials" in low:
            signals["c2pa"] = True
    except Exception:
        pass
    try:
        exif = piexif.load(path)
        meta = {}
        for ifd in ("0th", "Exif", "GPS"):
            for tag, val in exif.get(ifd, {}).items():
                tname = piexif.TAGS.get(ifd, {}).get(tag, {}).get("name", str(tag))
                if isinstance(val, bytes):
                    val = val.decode("utf-8", "ignore")
                meta[tname] = str(val)
        if meta.get("Make") or meta.get("Model"):
            signals["camera"] = True
        software = meta.get("Software", "")
        for s in EDIT_SOFTWARE:
            if s.lower() in software.lower():
                signals["editing"] = software[:60]
                break
    except Exception:
        pass
    return signals

def apply_forensic_cap(gem_score, signals, from_video=False):
    """Gemini ke visual score ko forensic signals se rokna/cap karna.
    'AI ke nishan nahi mile' ka matlab 'pakka asli' NAHI hota — aaj ke AI
    generator pores/reflection tak fake bana dete hain. Bina camera ke
    sakaratmak saboot ke photo ko 'Bharosa karo' (70+) nahi mil sakta."""
    final = gem_score
    flags = []
    if signals.get("ai_tag"):
        final = min(final, 20)
        flags.append(f"AI GENERATOR SIGNATURE: a '{signals['ai_tag']}' generator tag was found inside the file — this is the strongest proof of AI generation, so the score was capped at 20")
    if signals.get("editing"):
        final = max(0, final - 15)
        flags.append(f"EDITING SOFTWARE SIGNATURE: found '{signals['editing']}' — 15 points deducted")
    if not from_video:
        if signals.get("whatsapp"):
            if final > 65:
                final = 65
            flags.append("WHATSAPP FORWARD: this photo appears to have arrived via WhatsApp — WhatsApp compression destroys the original forensic traces, so a forwarded photo cannot be certified 'Trustworthy' (70+); the score was capped at 65")
        elif not signals.get("camera"):
            if final > 69:
                final = 69
            flags.append("NO CAMERA PROOF FOUND: the file carries no camera/phone metadata (model, time). Not finding AI signs is NOT proof of being real — so the score was capped at 69")
        else:
            flags.append("CAMERA METADATA FOUND: the photo carries a real camera/phone record (model/time) — positive evidence that it is genuine")
    return final, flags

def kaagaz_jaanch(path):
    stats, diff = ela_analysis(path)
    flags = metadata_flags(path)
    hot = stats["hot_blocks"]
    max_z = stats["max_z"]
    # Asli forensic fark: BADLA hua hissa aksar CHHOTA aur LOCALIZED hota
    # hai (kuch hi block alag). Text/print ka pattern poori photo me FAILA
    # hota hai — use galti se editing mat samjho (purani galti yahi thi,
    # isiliye asli certificate bhi Suspicious aa jata tha).
    if 1 <= hot <= 10 and max_z > 10:
        flags.append(("ELA HOTSPOT: one small area has a compression pattern very different from the rest of the document — that part may have been altered", 35))
    elif 1 <= hot <= 10 and max_z > 6:
        flags.append(("ELA SUSPICION: one small area's pattern is slightly different from the rest", 15))
    elif hot > 10:
        flags.append(("ELA PATTERN SPREAD OUT: compression traces are spread across the whole document — common in text/print", 5))
    else:
        flags.append(("ELA CLEAN: the compression pattern is uniform across the whole document", 0))
    score = 100
    for _, penalty in flags:
        score -= penalty
    return max(0, score), flags, stats["anomaly"], diff

def band(score):
    if score >= 70:
        return "Trustworthy"
    if score >= 50:
        return "Suspicious"
    return "Not Trustworthy"

def rang(score):
    if score >= 70:
        return "green"
    if score >= 50:
        return "orange"
    return "red"

CHEHRA_MODELS = ["gemini-3-flash-preview", "gemini-3.8-flash", "gemini-3.5-flash-lite"]

def _gemini_json(path, prompt, max_tokens=800):
    """Gemini vision se JSON jawab — model chain ke saath (quota par agla
    model). (data, error) लौटाता hai; key na ho to (None, None) — matlab
    'AI uplabdh nahi', caller forensic-only raaste par chala jaye."""
    import time
    key = os.environ.get("GEMINI_API_KEY", "")
    if not key:
        return None, None
    try:
        import google.generativeai as genai
    except Exception:
        return None, None
    genai.configure(api_key=key)
    img = Image.open(path).convert("RGB")
    img.thumbnail((1024, 1024))
    last_err = ""
    for name in CHEHRA_MODELS:
        try:
            model = genai.GenerativeModel(name)
            resp = model.generate_content([prompt, img],
                                          generation_config={"max_output_tokens": max_tokens},
                                          request_options={"timeout": 15})
            txt = resp.text.replace("```json", "").replace("```", "").strip()
            return json.loads(txt), None
        except Exception as e:
            last_err = f"{name}: {type(e).__name__}"
            time.sleep(0.5)
    return None, last_err

def chehra_jaanch(path, from_video=False, filename=""):
    key = os.environ.get("GEMINI_API_KEY", "")
    if not key:
        return None, "GEMINI_API_KEY is not set — it is required for the Photo Check"
    prompt = ("You are a photo forensic checker. Examine these 6 signals ONE BY ONE and write a "
              "separate flag for EVERY signal — whether it looks clean or suspicious, do not skip any: "
              "1) Skin texture — are pores and fine lines visible, or is the skin plastic-smooth? "
              "2) Hands and fingers — are the count, joints and shape correct, or deformed? "
              "3) Ears and their edges — are the shape, joins and symmetry correct? "
              "4) Eyes and glasses — are reflections, frame joins and symmetry correct? "
              "5) Background — is there any warping, distortion, or broken text or objects? "
              "6) Lighting and shadows — does the light on the face match the background? "
              "MOST IMPORTANT: today's AI generators fake skin pores, acne and eye reflections so "
              "realistically that catching them by eye alone is nearly impossible. So 'I found nothing "
              "wrong' does NOT mean 'this is definitely real'. On the other hand, natural noise, slight "
              "blur and JPEG compression are NORMAL in phone/webcam photos — do not treat those alone "
              "as AI signs. "
              "Scoring scale: clear AI signs → below 40; slight suspicion → 40-60; no signs found → "
              "between 61 and 75 — NEVER go above that, because without camera evidence no photo can "
              "be proven genuine by eye alone. In the summary, state honestly whether it is 'no signs "
              "found' or 'proven real' — there is a difference between the two. "
              "Reply in English, JSON only: {\"score\": 0-100, \"summary\": \"the detailed verdict in 2 lines\", "
              "\"flags\": [\"Signal name: what you observed, in detail (at most 2 short lines) — at least 6 flags, one per signal\"]}")
    data, last_err = _gemini_json(path, prompt, max_tokens=700)
    if data is None:
        return None, ("All three Gemini models are stuck on quota/busy right now — please try again in a little while "
                      f"(last error: {last_err})")
    # Visual score ke upar forensic rok — yahi asal fix hai. Gemini ki
    # aankh akele faisla nahi karegi; file ke saboot bhi bolenge.
    gem_score = data.get("score", 50)
    signals = photo_forensic(path, filename)
    final, cap_flags = apply_forensic_cap(gem_score, signals, from_video=from_video)
    data["score"] = final
    data["flags"] = list(data.get("flags", [])) + cap_flags
    data["info"] = (f"Gemini scored {gem_score}/100 by eye; after the file's forensic signals, "
                    f"the final score is {final}/100")
    if signals.get("c2pa"):
        data["flags"].append("CONTENT CREDENTIALS (C2PA): the file carries a digital-signature record — it can reveal which tool created this photo")
    return data, None

def upi_jaanch(path, filename=""):
    """UPI payment screenshot ki jaanch — nakli screenshot se dukaan-daar
    aur aam aadmi thaga jata hai. Teen parat: (1) ELA — amount wale hisse
    me editing ke nishan, (2) file forensic — editor/AI ke tag, WhatsApp
    forward, (3) Gemini se details padhna + visual jaanch, phir Python
    ke sakht niyam: UTR format, date, amount ki maujoodgi."""
    stats, diff = ela_analysis(path)
    signals = photo_forensic(path, filename)
    flags = []
    info = []
    penalties = 0
    cap = 100

    # --- Parat 1: ELA (amount aksar ek chhote hisse me badla jata hai) ---
    hot, max_z = stats["hot_blocks"], stats["max_z"]
    if 1 <= hot <= 10 and max_z > 10:
        flags.append("ELA HOTSPOT: one small area of this screenshot (often the amount or name) has a compression pattern very different from the rest — that part may have been edited")
        penalties += 25
    elif 1 <= hot <= 10 and max_z > 6:
        flags.append("ELA SUSPICION: one small area's compression pattern is slightly different from the rest of the screenshot")
        penalties += 12
    elif hot > 10:
        flags.append("ELA PATTERN SPREAD OUT: compression traces are spread across the whole screenshot — common in genuine app screens full of text and icons")
    else:
        flags.append("ELA CLEAN: the compression pattern is uniform across the whole screenshot")

    # --- Parat 2: file forensic signals ---
    if signals.get("ai_tag"):
        cap = min(cap, 20)
        flags.append(f"AI GENERATOR SIGNATURE: a '{signals['ai_tag']}' tag was found inside the file — a genuine payment screenshot never carries this; score capped at 20")
    if signals.get("editing"):
        flags.append(f"EDITING SOFTWARE SIGNATURE: found '{signals['editing']}' — fake payment screenshots are commonly built in editing apps; 20 points deducted")
        penalties += 20

    # --- Parat 3: Gemini se details + visual jaanch ---
    prompt = ("You are a UPI payment-screenshot forensic checker (apps: Google Pay, PhonePe, Paytm, BHIM). "
              "First READ these fields exactly as shown: amount (just the number, no symbol), "
              "utr (the UPI transaction ID / UTR / Ref No — digits only, empty string if not visible), "
              "date_iso (the transaction date as YYYY-MM-DD, empty string if not visible), "
              "app (which app's screen this looks like), payer (who paid), payee (who received). "
              "Then examine these visual signals and write one flag per signal: "
              "1) Amount digits — do their font, weight and alignment match the rest of the text, or do they look pasted/edited? "
              "2) App layout — do the colours, logo, tick mark and layout match the genuine app? "
              "3) Status area — does the 'success/completed' area show editing traces, uneven sharpness or mismatched background? "
              "4) Text sharpness — is the UTR/name text as sharp as the rest, or oddly sharper/blurrier (a sign of pasting)? "
              "Scoring scale for visual_score: clear editing signs → below 40; slight suspicion → 40-60; "
              "looks like a genuine app screen → 61-80 (never above 80 by eye alone). "
              "Reply in English, JSON only: {\"visual_score\": 0-100, \"amount\": \"\", \"utr\": \"\", "
              "\"date_iso\": \"\", \"app\": \"\", \"payer\": \"\", \"payee\": \"\", "
              "\"summary\": \"the verdict in 2 lines\", \"flags\": [\"Signal name: what you observed\"]}")
    gem, _err = _gemini_json(path, prompt, max_tokens=800)
    summary = None
    if gem is not None:
        base = gem.get("visual_score", 50)
        flags = list(gem.get("flags", [])) + flags
        summary = gem.get("summary")
        amount = str(gem.get("amount", "")).strip()
        utr_raw = str(gem.get("utr", "")).strip()
        date_iso = str(gem.get("date_iso", "")).strip()
        app_name = str(gem.get("app", "")).strip()
        # --- Python ke sakht niyam (AI ki raay se upar) ---
        utr_digits = re.sub(r"\D", "", utr_raw)
        if utr_raw:
            if len(utr_digits) == 12 and utr_raw.replace(" ", "").isdigit():
                flags.append(f"UTR FORMAT OK: the transaction ID is a proper 12-digit UPI reference (…{utr_digits[-4:]})")
            else:
                flags.append(f"UTR FORMAT WRONG: the transaction ID shown ('{utr_raw[:24]}') is not a standard 12-digit UPI reference — genuine UPI payments always have one")
                penalties += 20
        else:
            flags.append("NO UTR / TRANSACTION ID FOUND: every genuine UPI success screen shows a 12-digit UTR or transaction ID — its absence is a strong fake sign")
            penalties += 15
        if not amount:
            flags.append("AMOUNT NOT READABLE: the amount could not be read clearly from this screenshot")
            penalties += 10
        if date_iso:
            try:
                d = _date.fromisoformat(date_iso)
                # 1 din ki chhoot — server UTC par hota hai, screenshot IST par
                if d > _date.today() + timedelta(days=1):
                    flags.append(f"FUTURE DATE: the screenshot shows {date_iso}, which is in the future — a real payment cannot be dated ahead; this is a strong fake sign")
                    penalties += 40
            except ValueError:
                pass
        seen = []
        if amount:
            seen.append(f"Amount ₹{amount}")
        if app_name:
            seen.append(f"App: {app_name}")
        if utr_digits:
            seen.append(f"UTR …{utr_digits[-4:]}")
        if date_iso:
            seen.append(f"Date: {date_iso}")
        if seen:
            info.append("Read from the screenshot — " + " · ".join(seen))
        info.append(f"Gemini scored {base}/100 by eye; after ELA, file forensics and the UTR/date rules, the final score is shown above")
    else:
        # Gemini uplabdh nahi (key/quota) — forensic-only faisla, imaandari se bataya gaya
        base = 75
        info.append("AI reading is unavailable right now (API key/quota) — this verdict is forensic-only: ELA + file signals. The UTR and date could not be read in this mode")

    if signals.get("whatsapp"):
        cap = min(cap, 65)
        flags.append("WHATSAPP FORWARD: this screenshot arrived via WhatsApp — forwarding destroys the original traces, so it cannot be certified 'Trustworthy' (70+); score capped at 65")

    score = max(0, min(cap, base - penalties))
    data = {"score": score, "summary": summary, "flags": flags, "info": info}
    return data, diff, None

# Scam message ke jaane-maane pattern — (title, regex, points, detail)
SCAM_PATTERNS = [
    ("OTP / PIN MAANGA GAYA", r"((otp|cvv|pin|password)\b[^.]{0,50}(share|sent|send|bata|enter|provide|bhej|dal)|((share|sent|send|bata|enter|provide|bhej)[^.]{0,40}(otp|cvv|pin|password)\b))", 30,
     "No bank, police or company ever asks for an OTP, CVV or PIN. Asking for it is itself proof of fraud."),
    ("DIGITAL ARREST KI DHAMKI", r"digital\s*arrest|arrest\s*warrant|(video\s*call|skype)[^.]{0,40}(police|cbi|court|judge)", 35,
     "'Digital arrest' does not exist in Indian law. Police/CBI never arrest anyone over a video call."),
    ("KYC / ACCOUNT BAND HONE KI DHAMKI", r"(kyc|account|khata|sim|card)[^.]{0,60}(block|band|suspend|expire|update|freeze)", 25,
     "Banks never block accounts over a message link. KYC is updated only inside the bank or its official app."),
    ("CUSTOMS / PARCEL ME DRUGS", r"(customs|parcel|courier|fedex|dhl)[^.]{0,60}(drug|seiz|illegal|narcotic|pakda|contraband)", 30,
     "The 'parcel with drugs' call is a scripted scam — customs never demands money on a call to release a parcel."),
    ("LOTTERY / KBC / INAAM KA LALACH", r"(lottery|kbc|jeet|won|prize|inaam|lucky\s*draw)[^.]{0,50}(lakh|crore|₹|rs\.?\s*\d)", 25,
     "You cannot win a lottery you never entered. Real prizes never ask for a fee or tax payment first."),
    ("PAISA DOUBLE / GUARANTEED PROFIT", r"(double|doguna|guaranteed|pakka|fix)[^.]{0,40}(paisa|money|profit|return|munafa|earning)", 25,
     "No genuine investment doubles money or guarantees profit. This promise is the oldest fraud script."),
    ("FEE MAANGI GAYI (JOB / REFUND / PRIZE)", r"(registration|processing|security|verification|handling)\s*(fee|charge|deposit|payment)", 20,
     "Asking for a fee before a job, refund or prize is released is a classic advance-fee fraud."),
    ("GHAR BAITHE KAMAI / TASK JOB", r"(part.?time|ghar\s*baithe|work\s*from\s*home|telegram)[^.]{0,60}(per\s*day|roz|daily|₹|rs\.?\s*\d)[^.]{0,30}(earn|kama|income|salary)?", 15,
     "'Like videos / rate hotels and earn daily' task jobs on Telegram/WhatsApp almost always end in a deposit scam."),
    ("SCREEN-SHARE APP DALNE KO KAHA", r"(anydesk|teamviewer|quick\s*support|rustdesk|screen\s*share)", 30,
     "Never install a screen-sharing app at a stranger's request — it hands them your whole phone, including banking apps."),
    ("SARKARI / BANK KE NAAM PAR DARR", r"\b(rbi|reserve\s*bank|income\s*tax|cbi|police|court|trai)\b[^.]{0,60}(notice|warning|legal|action|case|fine|jurmana)", 15,
     "Real departments send written notices by post/court — they never threaten legal action over WhatsApp or SMS."),
    ("REFUND / CASHBACK KE NAAM PAR LINK", r"(refund|cashback)[^.]{0,50}(click|link|claim|milega|pane)", 15,
     "Refunds come back to the original payment method automatically. A link to 'claim' a refund steals card details."),
    ("JALDBAAZI KA PRESSURE", r"(turant|immediately|abhi\s*(karo|call|click)|last\s*chance|offer\s*khatm|sirf\s*aaj)[^.]{0,50}(karo|kare|click|call|bhej|payment|pay)", 10,
     "Scammers create false urgency so you act before you think. Any message that forbids you time to verify is suspect."),
]

def sandesh_jaanch(text):
    """Scam message / SMS / WhatsApp forward ki jaanch — shudh niyam-based
    (koi API nahi), taaki quota khatm ho tab bhi ye jaanch hamesha chale.
    Score = message kitna SURAKSHIT lagta hai (100 = koi pattern nahi)."""
    low = text.lower()
    flags = []
    total = 0
    for title, pattern, points, detail in SCAM_PATTERNS:
        if re.search(pattern, low):
            flags.append((title, detail))
            total += points
    urls = re.findall(r"(https?://[^\s]+|www\.[^\s]+|\b[a-z0-9-]+\.(?:xyz|top|click|live|site|online|buzz)\b|bit\.ly/[^\s]*|tinyurl\.com/[^\s]*|t\.co/[^\s]+)", low)
    if urls:
        flags.append(("SHAAK WALA LINK", "The message carries a shortened or unknown-domain link. Never open such links or enter bank details on the page they open."))
        total += 15
    if not flags:
        return {"score": 85, "flags": [("NO KNOWN SCAM PATTERN FOUND",
                 "No common fraud pattern matched. Still verify the sender independently — a clean pattern check is a signal, not a guarantee.")]}
    return {"score": max(0, 100 - total), "flags": flags}

def video_frames(path, max_frames=3):
    import cv2
    cap = cv2.VideoCapture(path)
    total = int(cap.get(cv2.CAP_PROP_FRAME_COUNT))
    frames = []
    if total > 0:
        step = max(1, total // max_frames)
        positions = [k * step for k in range(max_frames)]
    else:
        positions = [0, 30, 60]
    for pos in positions:
        cap.set(cv2.CAP_PROP_POS_FRAMES, pos)
        ok, frame = cap.read()
        if not ok:
            break
        fp = os.path.join(UPLOAD_FOLDER, f"frame_{len(frames)}.jpg")
        cv2.imwrite(fp, frame)
        frames.append(fp)
    cap.release()
    return frames

def awaaz_jaanch(path):
    try:
        w = wave.open(path, "rb")
        frames = w.readframes(w.getnframes())
        sr = w.getframerate()
        audio = np.frombuffer(frames, dtype=np.int16).astype(np.float32) / 32768.0
    except Exception:
        return None, "Only WAV files work for now — convert the MP3 to WAV and try again"
    if len(audio) < sr // 2:
        return None, "The audio is too short — provide at least 2–3 seconds of voice"
    win = max(1, int(sr * 0.05))
    n = (len(audio) // win) * win
    energies = np.sqrt(np.mean(audio[:n].reshape(-1, win) ** 2, axis=1))
    variation = float(np.std(energies) / (np.mean(energies) + 1e-9))
    score = 100
    if variation < 0.35:
        flags = [("VOICE TOO FLAT", "The entire voice stays at one loudness level — a clone/synthetic pattern")]
        score -= 35
    elif variation < 0.60:
        flags = [("VOICE SOMEWHAT FLAT", "There is little variation in the voice — listen carefully")]
        score -= 15
    else:
        flags = [("VOICE NATURAL", "The loudness of the voice varies naturally")]
    return {"score": max(0, score), "flags": flags}, None

@app.route("/")
def home():
    return render_template("index.html")

@app.route("/uploads/<path:filename>")
def uploaded_file(filename):
    return send_from_directory(UPLOAD_FOLDER, filename)

@app.route("/check", methods=["POST"])
def check():
    kind = request.form.get("kind", "")
    kind_label = {"document": "Document Check", "photo": "Photo Check",
                  "voice": "Voice Check", "video": "Video Check",
                  "upi": "UPI Screenshot Check", "message": "Scam Message Check"}.get(kind, kind)
    score = None
    reasons = []
    info = []
    ela_url = None
    summary = None
    error = None
    fname = ""
    if kind == "message":
        text = (request.form.get("message_text") or "").strip()
        fname = "Pasted message"
        if not text:
            error = "Paste a message first — then the check can run"
        elif len(text) < 10:
            error = "The message is too short to check — paste the full message"
        else:
            data = sandesh_jaanch(text)
            score = data["score"]
            reasons = data["flags"]
            fname = f"Pasted message ({len(text)} characters)"
            info.append("Rule-based check against 12 known fraud patterns — works without any AI/API")
        return render_template("result.html", score=score, band=band(score) if score is not None else "",
                               rang=rang(score) if score is not None else "red", kind_label=kind_label,
                               filename=fname, info=info, reasons=reasons,
                               ela_url=ela_url, summary=summary, error=error)
    file = request.files["file"]
    fname = file.filename
    path = os.path.join(UPLOAD_FOLDER, file.filename)
    file.save(path)
    if kind == "document":
        score, flags, anomaly, diff = kaagaz_jaanch(path)
        ela_buffer = io.BytesIO()
        diff.save(ela_buffer, "PNG")
        ela_url = "data:image/png;base64," + base64.b64encode(ela_buffer.getvalue()).decode()
        info.append(f"ELA anomaly: {anomaly:.2f}")
        reasons = [(name, "") for name, _ in flags]
    elif kind == "photo":
        data, err = chehra_jaanch(path, filename=file.filename)
        if err:
            error = err
        else:
            score = data.get("score", 50)
            summary = data.get("summary")
            if data.get("info"):
                info.append(data["info"])
            reasons = [(flag, "") for flag in data.get("flags", [])]
    elif kind == "upi":
        data, diff, err = upi_jaanch(path, filename=file.filename)
        if err:
            error = err
        else:
            score = data.get("score", 50)
            summary = data.get("summary")
            info.extend(data.get("info", []))
            reasons = [(flag, "") for flag in data.get("flags", [])]
            ela_buffer = io.BytesIO()
            diff.save(ela_buffer, "PNG")
            ela_url = "data:image/png;base64," + base64.b64encode(ela_buffer.getvalue()).decode()
    elif kind == "video":
        frames = video_frames(path)
        if not frames:
            error = "Could not extract frames from the video — please try an MP4 video"
        else:
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=len(frames)) as pool:
                results = list(pool.map(lambda p: chehra_jaanch(p, from_video=True), frames))
            scores = []
            worst = None
            for data, err in results:
                if err:
                    error = err
                    break
                scores.append(data.get("score", 50))
                if worst is None or data.get("score", 50) < worst.get("score", 50):
                    worst = data
            if not error:
                # Ek kharab/blur frame poori video ko na dubaye — score
                # beech wala (median) frame; saboot sabse kamzor frame ke.
                ordered = sorted(scores)
                score = ordered[len(ordered) // 2]
                info.append(f"Checked {len(frames)} frames sampled across the whole video — the video score is the median frame; the evidence shown is from the weakest frame")
                reasons = [(flag, "") for flag in worst.get("flags", [])]
    elif kind == "voice":
        data, err = awaaz_jaanch(path)
        if err:
            error = err
        else:
            score = data["score"]
            reasons = data["flags"]
    return render_template("result.html", score=score, band=band(score) if score is not None else "",
                           rang=rang(score) if score is not None else "red", kind_label=kind_label,
                           filename=fname, info=info, reasons=reasons,
                           ela_url=ela_url, summary=summary, error=error)

if __name__ == "__main__":
    app.run(debug=True)
