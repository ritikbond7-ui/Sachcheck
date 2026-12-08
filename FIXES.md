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
