from flask import Flask, request, render_template, send_from_directory
import os
import io
import base64
import json
import wave
import re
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

def chehra_jaanch(path, from_video=False, filename=""):
    import time
    import google.generativeai as genai
    key = os.environ.get("GEMINI_API_KEY", "")
    if not key:
        return None, "GEMINI_API_KEY is not set — it is required for the Photo Check"
    genai.configure(api_key=key)
    img = Image.open(path).convert("RGB")
    img.thumbnail((1024, 1024))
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
    # Chain chhoti rakhi hai jaan-boojh kar: Vercel function ki limit 60
    # second hai. Purani chain (3 model x 2 try x 40s) usi limit se bahar
    # jaakar 504 timeout deti thi. Ab har model sirf 1 try, 15s timeout —
    # quota error waise bhi turant aa jata hai, to chain tez chalti hai.
    last_err = ""
    data = None
    for name in CHEHRA_MODELS:
        try:
            model = genai.GenerativeModel(name)
            resp = model.generate_content([prompt, img],
                                          generation_config={"max_output_tokens": 700},
                                          request_options={"timeout": 15})
            txt = resp.text.replace("```json", "").replace("```", "").strip()
            data = json.loads(txt)
            break
        except Exception as e:
            last_err = f"{name}: {type(e).__name__}"
            time.sleep(0.5)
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
    file = request.files["file"]
    kind = request.form["kind"]
    path = os.path.join(UPLOAD_FOLDER, file.filename)
    file.save(path)
    score = None
    reasons = []
    info = []
    ela_url = None
    summary = None
    error = None
    kind_label = {"document": "Document Check", "photo": "Photo Check",
                  "voice": "Voice Check", "video": "Video Check"}.get(kind, kind)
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
                           filename=file.filename, info=info, reasons=reasons,
                           ela_url=ela_url, summary=summary, error=error)

if __name__ == "__main__":
    app.run(debug=True)
