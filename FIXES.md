# SachCheck — Fix Round Report (8 Dec 2026)

Review ki poori list par kaam hua. Original repo ko haath NAHI lagaya —
patched copy pehle `sachcheck-fixed/` me bani, saare tests pass hue,
phir wahi code asli repo (`sachcheck-github/`) me update hua
(backup: `sachcheck-github-backup-20261208/`).

**Tests: 34/34 PASS** (`python -m pytest tests/ -q`)
- tests/test_sandesh.py — 56-message dataset (28 scam + 28 sahi) + acceptance tests
- tests/test_core.py — band/caps/link-checker/filename/Gemini-validation
- tests/test_whatsapp.py — signature, dedupe, routing, background processing
- tests/test_smoke.py — Flask test-client smoke (traversal, non-image, oversize, cleanup)
Server smoke (asli `python app.py` boot): home 200, webhook verify OK, **Debug mode: off**.

## Round 1 — 6 confirmed bugs
1. **Scoring band bug — DONE.** `sandesh_jaanch` ab severity-cap model par hai:
   OTP (sev 30) → score ≤ 30, KYC/lottery (25) → ≤ 35, sabse halka pattern bhi ≤ 59.
   Pattern na mile to `unknown=True`, label **"Unknown — no strong signs found"** (grey),
   score ke saath green kabhi NAHI. Web UI aur WhatsApp reply dono me wahi label.
   Acceptance test: `test_otp_kyc_lottery_are_red`, `test_scam_messages_never_green`,
   `test_legit_messages_are_unknown_not_trustworthy` — PASS.
   Bonus sudhaar: asli bank ke "OTP share NA karo" wale protective message ko
   scam NAHI mana jata (`_PROTECTIVE_PHRASES` guard + test).
2. **Path traversal — DONE.** Har upload `secure_filename` + uuid prefix se
   banta hai (`sanitize_upload_name`). Test: `test_traversal_filename_cannot_escape` — PASS.
3. **Public uploads — DONE.** `/uploads/<filename>` route HATA diya (test me 404).
   Har file per-request temp folder me jaati hai aur `finally` me poora
   folder delete hota hai. Test: `test_upload_deleted_after_check` — PASS.
4. **500 crashes — DONE.** Khali filename, galat extension, non-image content
   (PIL verify se sniff), khali file — sab par saaf error page, crash NAHI.
   `MAX_CONTENT_LENGTH` ~4.5 MB + 413 handler (Vercel limit note ke saath).
   Tests: `test_non_image_file_clean_error_no_500`, `test_empty_filename_no_500`,
   `test_oversized_file_gets_413_not_500` — PASS.
5. **Cross-user clash — DONE.** Per-request uuid folder + uuid filename;
   video frames bhi usi folder me bante aur saath delete hote hain.
6. **debug=True — DONE.** `app.run` ab env se: `HOST`/`PORT`/`FLASK_DEBUG`
   (default debug **False**). Server log me "Debug mode: off" verify kiya.

## Round 2 — Gemini + WhatsApp hardening
7. **Gemini validation — DONE.** `validate_gemini_payload` + `_coerce_score`:
   score number me coerce + 0–100 clamp; string/NaN/malformed par jawab
   reject aur rule-based/forensic fallback (500 NAHI). Dono vision prompts
   me `INJECTION_GUARD` — image ke andar ka text DATA hai, instruction NAHI.
   Tests: `test_coerce_score`, `test_validate_gemini_payload` — PASS.
8. **Webhook signature + dedupe + background — DONE.** `X-Hub-Signature-256`
   HMAC jaanch (`WHATSAPP_APP_SECRET`; galat/unsigned POST → 403, test PASS).
   Message-id dedupe TTL 1 ghanta (Meta retry par duplicate reply NAHI — test PASS).
   Webhook turant 200, processing background thread me (`WHATSAPP_PROCESS_SYNC=1`
   debug ke liye). Note: serverless (Vercel) par background thread function
   freeze ke saath kat sakta hai — wahan sync mode zyada bharosemand rahega.
9. **Image-type routing — DONE.** `classify_image_type` pehle type pehchanta
   hai (upi/photo/document — Gemini ya filename/EXIF/aspect heuristic), phir
   sahi jaanch lagti hai. Normal photo ko ab "UTR missing" penalty NAHI milti
   (WhatsApp test me assert kiya). Saath hi forensic-only mode me UPI ki
   UTR-penalty bhi NAHI lagti (UTR padha hi nahi gaya to jurmana kaisa).
10. **Phone masking + media limit — DONE.** Logs me number `mask_phone` se
    (sirf aakhri 2 digit). Media download streaming + `WHATSAPP_MEDIA_MAX_BYTES`
    (default 10 MB) limit.

## Round 3 — detection honesty
11. **ELA on PNG — DONE.** UPI jaanch me PNG par ELA score NAHI kaat-ti —
    flag me wajah likhi hai; ELA map sirf reference ke liye dikhta hai.
12. **EXIF/C2PA — DONE.** Camera EXIF ab "positive evidence" NAHI — score
    nahi badhata, wording "context only — EXIF can be faked". C2PA par
    wording: "presence detected, signature NOT verified".
13. **Video — DONE (ek seema ke saath).** Ab 8 frames, video ke 5%–95% par
    baante hue (pehla frame position 0 wala NAHI). Sasta temporal check:
    lagbhag na-badalne wale frames par "STATIC VIDEO" note. Oversize video
    par 413 + Vercel ~4.5 MB wali saaf chetaavni. PARTIAL is sense me ki
    gehri temporal deepfake jaanch (optical flow waghera) NAHI jodi gayi —
    sirf static-frame sanket hai.
14. **Link checker — DONE.** Official-domain allowlist (bade Indian bank,
    UPI, .gov.in/.nic.in) par koi penalty NAHI; lookalike par sakht penalty
    (token + edit-distance + homoglyph heuristics — `hdfcbnk-secure.com`,
    `hdfcbank.com.evil.ru` dono pakde jate hain, tests PASS); shortener par
    15; anjaan link par sirf halki chetaavni (5). Ek jhoothi chetaavni pakdi
    aur theek ki: chhote tokens par edit-distance band kiya (`bit.ly` ko
    'rbi' lookalike keh raha tha).
15. **Voice weak signal — DONE.** Penalty 35→15 aur 15→7; har flag me
    "WEAK SIGNAL" likha hai ki ye akele saboot NAHI hai.

## Round 4 — tests
16. **Test set — DONE.** 56 message (28 scam + 28 sahi; English + Hinglish +
    Devanagari Hindi) `tests/test_sandesh.py` me, expected band ke saath.
    Kul suite: **34 tests, sab PASS.**

## Round 5 — repo cleanup
17. **Single codebase — DONE.** Ek hi `app.py`; WhatsApp ab `whatsapp.py`
    me Flask **Blueprint** hai (purani duplicate app.py copy khatm).
    `api/index.py` wahi app import karta hai — ek hi entrypoint kahani.
    Har requirements me `opencv-python-headless` (5.0.0.93 pin PyPI par
    verify kiya). README naye structure/env/limits/security ke saath
    update; WHATSAPP-SETUP.md me `WHATSAPP_APP_SECRET` wala step joda.

## PARTIAL / NOT-DONE (imaandari se)
- **Video temporal jaanch PARTIAL** — static-frame sanket hai, asli
  motion/temporal deepfake analysis NAHI (upar item 13 dekho).
- **Webhook background thread** — long-running server (Render/local) par
  sahi hai; Vercel serverless par thread kat sakta hai, isliye
  `WHATSAPP_PROCESS_SYNC=1` ka raasta rakha hai.
- **Dedupe memory** — in-memory set hai; server restart par saaf ho jata
  hai aur multi-instance par share NAHI hota. Chhote scale par kaafi hai;
  bade launch par Redis/DB lagega.
- GitHub push aur Vercel deploy is round me NAHI kiye — wo Ritik ka button hai.

---

# Fix Round 2 (9 Dec 2026) — verified code review ke baad

Ek dusri, gehri code review aayi jisme reviewer ne kai bugs **chalakar**
confirm kiye the (unke paas asli Gemini key/WhatsApp account NAHI tha —
Gemini ka andar ka behaviour unke liye bhi mock tha). Is round me wahi
sab theek kiya gaya; har fix ke saath review ke apne probe case par
regression test hai (`tests/test_round2.py`, 31 naye tests).
Backup: `sachcheck-github-backup-20261209/`.

**Tests: 65/65 PASS** (purane 34 + naye 31).

## 🔴 Critical — sab DONE
1. **Imaandar verdict policy poore tool par — DONE.** UPI, document,
   voice aur video jaanch ab **kabhi green ("Trustworthy") NAHI** hoti:
   score 69 par capped, aur koi pakka bura saboot na mile to verdict
   **Unknown — "koi red flag nahi mila"**. UPI ke saath hamesha
   "apne bank app/SMS me credit dekho" wali salah (ye tool paisa
   pahuncha ya NAHI, bata hi nahi sakta). Review ke probe (saaf PNG par
   Gemini 80 → green; sifar se bani document image → 95 green; natural
   awaaz → 100 green) ab teeno regression test me band hain.
2. **Video scoring — DONE.** `video_jaanch` dobara likhi: verdict
   **sabse kharab segment** tay karta hai; purani
   `unknown = worst.unknown and score >= 60` wali line aur median wala
   hisaab khatm — evidence aur verdict ab takra NAHI sakte.
3. **Link userinfo bypass — DONE.** Host ab `urlsplit().hostname` se
   nikalta hai; `https://hdfcbank.com:x@evil.ru/login` par ab sakht
   "USERINFO TRICK" flag (severity 30) lagta hai — pehle zero flags the.
4. **OTP protective bypass — DONE.** Protective-phrase ki chhoot ab
   **sentence level** par hai: message ki shuruaat me "Never share OTP."
   jodne se OTP pattern skip NAHI hota; bank ki asal chetaavni wali
   sentence ab bhi maaf hai.
5. **ELA flat-screen jhootha HOTSPOT — DONE.** Sigma floor ab kam se
   kam 0.5 raw-diff unit hai (pehle median=0 par floor bhi ~0 ho jata
   tha). Sada safed JPEG screen par hot_blocks = 0; saaf UPI test image
   ab red NAHI aati (regression test: score ≥ 50, ≤ 69).

## 🟠 High — sab DONE
- **Regex DoS — DONE.** `_URL_RE` dobara likha: DNS-niyam wala seemit
  label (≤63 chars, ek hi character-class run). 64k 'a-a-a-…' probe:
  **2.8 sec → 0.1 sec**. Saath me message text par **5000-char cap**
  (route + `sandesh_jaanch` dono me).
- **WhatsApp signature fail-CLOSED — DONE.** Production (VERCEL env)
  par `WHATSAPP_APP_SECRET` na ho to POST reject (403); bina secret ke
  forged POST par bot reply NAHI karta. Local dev me warning ke saath
  purana vyavhaar.
- **WhatsApp message loss — DONE.** (a) Har message ka apna try/except —
  ek crash se payload ke baaki message drop NAHI hote. (b) Dedupe mark
  ab **safal processing ke baad** lagta hai — crash hue message par
  Meta ka retry swallow NAHI hota. (c) `_gemini_json` me image kholna
  try ke andar hai (`_load_rgb`) — kharab image par saaf error, exception
  bahar NAHI.
- **Reaction/junk — DONE.** Emoji reaction par bot chup rehta hai
  (HELP_REPLY NAHI). WhatsApp par aaye non-image bytes par verdict NAHI
  jata — pehle PIL verify, phir saaf "ye image nahi lagti" wala jawab.
- **Vercel background thread — DONE.** Vercel par webhook processing
  ab **default sync** hai (`WHATSAPP_PROCESS_SYNC=0` se hi background).
- **UPI null fields — DONE.** Saare Gemini field None-safe (`_s()`);
  "UTR FORMAT WRONG ('None')" / "Amount ₹None" khatm. PhonePe-jaisa
  alphanumeric Transaction ID (T2312…) ab sahi format mana jata hai.
- **Flags severity sort — DONE.** Sandesh aur UPI dono ke flags ab
  severity ke hisaab se lage hain — FUTURE DATE / UTR WRONG jaise
  decisive sanket WhatsApp reply ke pehle flags me dikhte hain.
- **Fallback classifier — DONE.** Sirf 9:16 lambai par image 'upi'
  NAHI banti; pakka sanket na ho to 'photo'.
- **Memory guard — DONE.** `Image.MAX_IMAGE_PIXELS` cap (default
  40 MP, env se badla ja sakta hai) + jaanch se pehle downscale
  (ELA 2000px, Gemini 1024px). 81 MP kala PNG ab size gate se nikal
  kar OOM NAHI kar sakta.
- **google-genai migration — DONE.** EOL `google-generativeai` hata;
  naya `google-genai` SDK, `response_mime_type="application/json"`,
  model chain env `GEMINI_MODELS` se configurable aur **stable model
  pehle** (Preview aakhir me). EXIF rotation ab har jaanch se pehle
  apply hoti hai (`_load_rgb`).
- **Privacy consent — DONE.** Home page par saaf notice: upload ki
  gayi photo/screenshot AI jaanch ke liye Google Gemini ko jati hai,
  server se turant delete hoti hai.

## 🟡 Medium — kiye gaye
- **Lookalike recall/precision — DONE.** Brand cores me hdfc/icici/axis
  + incometax jode; hdfc-bank.com, icici-login.com, axis-bank-update.in,
  kotakbank-secure.com, sbiyono-rewards.in, incometax-refund.in ab
  sakht (30) pakde jate hain. False positive theek: official-domain ka
  substring match ab label-boundary par hai (mysbi.co.in saaf), aur
  edit-distance sirf 6+ akshar wale core par ≤1 (kodak.com, ruby.com,
  robin.in ab red NAHI). Ek jaan-boojh chhoot: `axis.com` asal dusri
  company (Axis Communications) hai, use lookalike NAHI mana jata.
- **Word-boundary — DONE.** sim/won/fix/pin par \b aur lottery se bare
  'won' hata; review ke 4 legit probe ("Simply update your address",
  "card will expire", "I won the match… Rs 200", "Wonderful news!
  salary Rs 45,000") ab red NAHI hote. KYC pattern do hisso me baanta:
  band/block ki dhamki sakht (25); sirf expire/update tabhi jab saath
  me jaldbazi/link ka pressure ho (20) — asli bank ka expiry reminder
  ab phansta NAHI.
- **Scam recall — DONE.** 7 naye pattern: bijli disconnect, .apk
  install, "Hi mum" naya number, India Post redelivery fee, galat
  transfer wapas maangna, Telegram stock tips, PAN inactive. Review ke
  7 grey jaane wale sample ab pakde jate hain (regression test).
- **Unknown par '?' — DONE.** Unknown verdict par number ki jagah
  **?** dikhta hai (web + WhatsApp dono me); score andar None rehta hai.
- **Video ek call — DONE.** 8 frame EK multi-image Gemini call me;
  ek kharab frame skip hota hai, poori video fail NAHI hoti.
- **ELA map downscale — DONE.** Result page ki ELA map 800px par
  downscale — 12 MP par ~4 MB wala response khatm.
- **Ops — DONE.** /check par saral rate limit (default 30/min/IP,
  env `SACHCHECK_RATE_LIMIT`), form par loading sthiti ("⏳ Checking…"),
  result par `Cache-Control: no-store`. Vercel entrypoint saaf kiya:
  `vercel.json` ab sirf `api/index.py` ko function manta hai (root
  `app.py` local chalane ke liye hai).

## SKIPPED / PARTIAL (imaandari se)
- **Video ki browser-side frame extraction** (review ka sujhav: browser
  me 8 frame nikaal kar upload) — NAHI kiya: poora upload flow badalna
  padta aur is round ke dayre se bahar tha. Server-side extraction +
  ek combined call se rate-limit wala maksad pura ho gaya.
- **Paid Gemini tier** (privacy ke liye review ka sujhav) — faisla
  Ritik ka hai (paisa lagta hai); is round me sirf consent notice laga.
- **Hindi detail text** (saare flag/detail abhi English me hain) —
  NAHI badla: is round ka dayra bugs/honesty tha; bhasha wala kaam
  alag round me behtar hoga.
- **1930 helpline result page par** — pehle se hi footer me hai
  ("report it on 1930"); UPI ke liye alag CTA ki jagah bank-verify
  wali salah har UPI result me jod di gayi hai.
- Dedupe ab bhi in-memory hai (restart par saaf) — round 1 wali seema
  barkarar; bade scale par Redis/DB lagega.
