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
            flags.append((f"EDITING SOFTWARE KA NISHAN: '{software}' mila", 20))
        if not meta:
            # Scan, screenshot aur WhatsApp photo me EXIF hota hi nahi —
            # ye aam baat hai, ispar number nahi katna chahiye.
            flags.append(("METADATA NAHI MILA: scan/WhatsApp photo me ye aam hai — ispar number nahi kata", 0))
    except Exception:
        flags.append(("METADATA PADH NAHI PAYE — ispar number nahi kata", 0))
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
        flags.append(f"AI GENERATOR KA NISHAN: file ke andar '{signals['ai_tag']}' generator ka tag mila — ye AI hone ka sabse pakka saboot hai, score 20 par roka gaya")
    if signals.get("editing"):
        final = max(0, final - 15)
        flags.append(f"EDITING SOFTWARE KA NISHAN: '{signals['editing']}' mila — score se 15 number kate")
    if not from_video:
        if signals.get("whatsapp"):
            if final > 65:
                final = 65
            flags.append("WHATSAPP FORWARD: ye photo WhatsApp se aayi hui lagti hai — WhatsApp ki compression me asli forensic nishan mit jate hain, isliye aisi photo ko pakka 'asli' (70+) nahi kaha ja sakta, score 65 par roka gaya")
        elif not signals.get("camera"):
            if final > 69:
                final = 69
            flags.append("CAMERA KA SABOOT NAHI MILA: file me kisi camera/phone ka metadata (model, samay) nahi hai. AI ke nishan na milna, asli hone ka saboot nahi hota — isliye score 69 par roka gaya")
        else:
            flags.append("CAMERA METADATA MILA: photo me asli camera/phone ka record (model/samaye) hai — ye asli hone ka sakaratmak saboot hai")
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
        flags.append(("ELA HOTSPOT: sirf ek chhote hisse ka compression pattern baaki kagaz se bahut alag hai — wahi hissa badla gaya ho sakta hai", 35))
    elif 1 <= hot <= 10 and max_z > 6:
        flags.append(("ELA SHAK: ek chhote hisse ka pattern thoda alag hai", 15))
    elif hot > 10:
        flags.append(("ELA PATTERN FAILA HUA: poore kagaz me compression ke nishan ghule hue hain — text/print par ye aam baat hai", 5))
    else:
        flags.append(("ELA SAAF: poore kagaz ka pattern ek jaisa hai", 0))
    score = 100
    for _, penalty in flags:
        score -= penalty
    return max(0, score), flags, stats["anomaly"], diff

def band(score):
    if score >= 70:
        return "Bharosa karo — Trustworthy"
    if score >= 50:
        return "Shak hai — Suspicious"
    return "Bharosa mat karo — Not Trustworthy"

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
        return None, "GEMINI_API_KEY set nahi hai — Chehra Jaanch ke liye key chahiye"
    genai.configure(api_key=key)
    img = Image.open(path).convert("RGB")
    img.thumbnail((1024, 1024))
    prompt = ("Tum ek photo forensic checker ho. Photo ke in 6 signals ko EK-EK karke jaancho, "
              "aur HAR signal ke baare me ek alag flag likho — chahe wo signal saaf ho ya shak wala ho, "
              "khaali mat chhodo: "
              "1) Skin texture — pores, lines dikh rahe hain ya plastic jaisi smooth hai? "
              "2) Haath aur ungliyaan — ginati, jod, aakaar sahi hai ya bigde hue? "
              "3) Kaan aur unke kinare — shape, jod, symmetry sahi hai? "
              "4) Aankhen aur chashma — reflection, frame ka jod, symmetry sahi hai? "
              "5) Background — warping, distortion, text ya cheezein bigdi hui hain? "
              "6) Lighting aur shadow — chehre aur background ki roshni match karti hai? "
              "SABSE ZAROORI BAAT: aaj ke AI generator skin ke pores, acne, aankhon ke reflection — "
              "sab kuch itna realistic bana dete hain ki aankh se pakadna lagbhag mumkin nahi. "
              "Isliye 'koi gadbad nahi dikhi' ka matlab 'ye pakka asli hai' BILKUL nahi hota. "
              "Dusri taraf, phone/webcam photo me natural noise, halki blur aur JPEG compression NORMAL hai — "
              "sirf inhe AI ka nishan mat samajhna. "
              "Score ka scale: saaf AI nishan dikhe to 40 se neeche; halka shak ho to 40-60; "
              "koi nishan nahi mila to 61-75 ke beech do — isse upar KABHI mat do, kyunki bina camera ke "
              "saboot ke koi bhi photo aankh bharose pakki asli sabit nahi hoti. Summary me imaandari se likho "
              "ki 'nishan nahi mile' hai ya 'asli sabit hua' hai — dono me farak hai. "
              "Sirf JSON do: {\"score\": 0-100, \"summary\": \"2 line me detail faisla\", "
              "\"flags\": [\"Signal ka naam: kya dekha, detail me (zyada se zyada 2 chhoti line) — kam se kam 6 flags, har signal ek\"]}")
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
        return None, ("Gemini ke teeno model abhi quota/busy par atke hain — thodi der baad phir try karo "
                      f"(aakhri error: {last_err})")
    # Visual score ke upar forensic rok — yahi asal fix hai. Gemini ki
    # aankh akele faisla nahi karegi; file ke saboot bhi bolenge.
    gem_score = data.get("score", 50)
    signals = photo_forensic(path, filename)
    final, cap_flags = apply_forensic_cap(gem_score, signals, from_video=from_video)
    data["score"] = final
    data["flags"] = list(data.get("flags", [])) + cap_flags
    data["info"] = (f"Gemini ne aankh se {gem_score}/100 diya; file ke forensic signals "
                    f"ke baad final score {final}/100 hai")
    if signals.get("c2pa"):
        data["flags"].append("CONTENT CREDENTIALS (C2PA): file me digital signature wala record mila hai — photo kis tool se bani, iska pata usi record se lag sakta hai")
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
        return None, "Abhi sirf WAV file chalegi — MP3 ko WAV me badal ke try karo"
    if len(audio) < sr // 2:
        return None, "Audio bahut chhota hai — kam se kam 2-3 second ki awaaz do"
    win = max(1, int(sr * 0.05))
    n = (len(audio) // win) * win
    energies = np.sqrt(np.mean(audio[:n].reshape(-1, win) ** 2, axis=1))
    variation = float(np.std(energies) / (np.mean(energies) + 1e-9))
    score = 100
    if variation < 0.35:
        flags = [("AWAAZ BAHUT FLAT", "Poori awaaz ek hi zor pe hai — clone/synthetic ka pattern")]
        score -= 35
    elif variation < 0.60:
        flags = [("AWAAZ THODI FLAT", "Awaaz me badlaav kam hai — dhyaan se suno")]
        score -= 15
    else:
        flags = [("AWAAZ NATURAL", "Awaaz ke zor me natural badlaav hai")]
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
    kind_label = {"document": "Kaagaz Jaanch", "photo": "Chehra Jaanch",
                  "voice": "Awaaz Jaanch", "video": "Video Jaanch"}.get(kind, kind)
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
            error = "Video se frame nahi nikaale ja sake — MP4 video try karo"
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
                info.append(f"{len(frames)} frame (poori video se bikhre hue) check kiye — video ka score beech wala (median) frame hai, saboot sabse kamzor frame ke hain")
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
