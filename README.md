# SachCheck — "Ye sach hai... ya banaya gaya hai?"

Ek hi jagah chhah jaanch: Kaagaz (document), UPI Screenshot
(fake payment screenshot pakdo), Chehra (deepfake photo), Sandesh
(scam message/WhatsApp forward), Awaaz (voice clone) aur Video.
Har jaanch deti hai ek score (0-100), saboot (ELA map + kaaran)
aur saaf salah. WhatsApp par bhi wahi jaanch chalti hai (bot).

## 🏆 Achievement
**3rd Position — Hacktoberfest '26 Hack Day** (Abhyudaya Club × MLH),
GL Bajaj Institute of Technology and Management, 24 October 2026.
Team DHT — 17 finalist teams ke beech.

## Project structure (ek hi codebase)
```
app.py            — poori web app + saari jaanch (ek hi file, koi copy nahi)
whatsapp.py       — WhatsApp webhook ek Flask Blueprint ke roop me
templates/        — index.html (home) + result.html
api/index.py      — Vercel entrypoint (wahi app import karta hai)
vercel.json       — Vercel function settings
requirements.txt  — dependencies (har jagah opencv-python-HEADLESS)
tests/            — pytest test suite (sandesh ke 50+ asli-jaise message bhi)
WHATSAPP-SETUP.md — WhatsApp bot jodne ke manual steps
FIXES.md          — Dec 2026 fix round ki poori report
```

## Chalane ka tareeka
1. `pip install -r requirements.txt`
2. Apni Gemini API key set karo (PowerShell: `$env:GEMINI_API_KEY = "key"`)
3. `python app.py` — phir browser me http://127.0.0.1:5000
   (Host/port/debug env se: `HOST`, `PORT`, `FLASK_DEBUG` — debug default OFF hai.)

## Environment variables
| Naam | Kaam |
|---|---|
| `GEMINI_API_KEY` | Photo/UPI/Video ki AI jaanch ke liye |
| `WHATSAPP_VERIFY_TOKEN` | Webhook verification ka khud banaya secret shabd |
| `WHATSAPP_TOKEN` | Meta access token (bot ke reply ke liye) |
| `WHATSAPP_PHONE_ID` | WhatsApp number ka Phone Number ID |
| `WHATSAPP_APP_SECRET` | Webhook signature (X-Hub-Signature-256) verification ke liye — production me ZAROOR set karo |
| `SACHCHECK_MAX_UPLOAD_BYTES` | Upload size limit (default 4500000) |
| `WHATSAPP_MEDIA_MAX_BYTES` | WhatsApp media download limit (default 10 MB) |
| `HOST` / `PORT` / `FLASK_DEBUG` | Local server settings |

## Seemayein (limits)
- **Upload limit ~4.5 MB** — Vercel par ek request ki limit hi itni hoti hai,
  isiliye zyada tar badi videos hosted version par upload NAHI hongi.
  Local server par limit env se badhai ja sakti hai.
- Score ek likelihood hai, pakka saboot nahi — duniya ka koi tool 100% sahi nahi hota.
- Awaaz jaanch abhi sirf WAV par hai, aur uska energy-variation signal
  KAMZOR (weak) hai — akele us par faisla mat lo.
- ELA PNG screenshots par score NAHI kaat-ti (PNG par ELA bharosemand nahi hota).

## Suraksha (security) notes
- Upload ki gayi file jaanch ke turant baad **delete** ho jati hai; koi
  public `/uploads` route NAHI hai — kisi ka Aadhaar/UPI screenshot
  naam jaankar NAHI khola ja sakta.
- File ke naam `secure_filename` + random uuid se bante hain — path
  traversal (`../`) naamumkin hai, aur do users ki files NAHI takrati.
- Sandesh jaanch me koi scam pattern mile to score severity se **cap**
  hota hai — OTP/KYC/lottery wala message kabhi green nahi hota.
  Kuch na mile to verdict **"Unknown"** hai, "Safe" NAHI.
- WhatsApp webhook par signature verification + message-id dedupe hai;
  phone number logs me masked jate hain.
- Gemini ke jawab strict validate hote hain (score 0-100 clamp, type
  check); image ke andar likha text AI ke liye instruction NAHI, sirf
  data hai (prompt-injection guard).

## Kaise kaam karta hai
- Kaagaz: ELA (Error Level Analysis) + EXIF metadata jaanch (Pillow, piexif, NumPy)
- UPI Screenshot: pehle image ki type pehchan, phir Gemini se amount/UTR/date
  padhna + sakht niyam (UTR 12-digit format, future-date pakad) + ELA
  (sirf JPEG par score) + editor-software signature
- Sandesh: jaane-maane fraud patterns (English + Hindi) par niyam-based
  jaanch — bina API ke hamesha chalti hai; link jaanch me official-domain
  allowlist + lookalike-domain pakad bhi hai
- Chehra/Video: Google Gemini API se vision jaanch + file-forensic caps;
  video me poori video me bikhre 8 frame + static-video sanket
- Awaaz: WAV ki energy-variation jaanch (wave + NumPy) — kamzor signal,
  isiliye kam weight

## Tests
`python -m pytest tests/ -q` — sandesh ke 56 asli-jaise message
(scam + sahi, Hindi + English + Hinglish), core logic, WhatsApp webhook
(signature/dedupe) aur Flask smoke tests.

## Credits / Dependencies
Flask, Pillow, piexif, NumPy, OpenCV (headless), google-generativeai
(Gemini API — Google). Koi bhi hissa kisi doosre project se copy nahi hai.

## Team DHT
- Ritik Raj (CSIT 2F) — poora project build, pitch aur demo
- Aniket Kumar (CSIT 2B) — team member
