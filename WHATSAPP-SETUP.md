# SachCheck WhatsApp Bot — Setup Guide (Sirf Tumhare Manual Steps)

Code taiyaar hai (`whatsapp.py` — ab ek Flask Blueprint hai, jo `app.py` se register hota hai). Ab jo steps bache hain, wo **sirf tumhare haath ke hain** —
kyunki inme tumhara Facebook/Meta account lagega. Ek-ek step aaram se karna, jaldi nahi hai.
Jis din code live server (Render) par deploy hoga, usi din Step 7–9 kaam aayenge —
us se pehle Step 1–6 karke rakh sakte ho.

> ⚠️ **Sabse zaroori baat:** Token ek secret password jaisa hota hai. Use **kabhi kisi ke
> saath share mat karna — chat me to bilkul nahi.** Wo sirf server ke "Environment Variables"
> wale khufiya khane me dalega (Step 9), jahan wo safe rehta hai.

---

## Step 1 — Meta Developer account banao
1. Browser me jao: **developers.facebook.com**
2. Upar right corner me **"Get Started"** (ya "Log In") par click karo.
3. Apne **Facebook account** se login karo (wahi wala jo tum use karte ho).
4. Agar pehli baar hai to kuch basic sawal puchega (naam, email verify) — complete kar lo.
   Email par ek verification code aayega, wo dalna hoga.

## Step 2 — Ek App banao
1. Upar menu me **"My Apps"** → **"Create App"** par click karo.
2. App type puchega — **"Business"** wala option chuno (agar "Other" dikhe to pehle Other, phir Business).
3. App ka naam likho: **SachCheck**
4. Apni email ID confirm karo → **Create App**.
5. Kabhi-kabhi Facebook password dobara maangta hai — daal dena.

## Step 3 — App me WhatsApp jodo
1. App ke dashboard par bahut saare products dikhenge (cards bane honge).
2. **"WhatsApp"** wale card par **"Set up"** click karo.
3. Ab left side ke menu me **"WhatsApp" → "API Setup"** naam ka page aa jayega — yahi hamara kaam ka page hai.

## Step 4 — API Setup page par 3 cheezein milegi (note kar lo)
Isi page par ye sab dikhega:
1. **Test Number** — Meta tumhe ek **muft test number** deta hai (aksar +1 555-xxx-xxxx jaisa
   American number hota hai). Yahi number aam logo ke liye "SachCheck ka WhatsApp number" banega
   (testing ke liye).
2. **Phone Number ID** — test number ke theek neeche ek lambi number-wali ID likhi hoti hai.
   Yahi hamari `WHATSAPP_PHONE_ID` hai. **Ise note kar lo.**
3. **Temporary Access Token** — "Temporary access token" ke neeche ek bahut lambi code-jaisi
   line hogi. Yahi hamari `WHATSAPP_TOKEN` hai. **Ise note kar lo (secret hai!).**
   ⏰ Dhyaan do: ye token **sirf 24 ghante** chalta hai. Permanent token ka tareeka aakhir me diya hai.

## Step 5 — Apna khud ka number "recipient" banao
Test number sirf unhi logo ko message bhej sakta hai jinke number pehle se jode gaye hon.
1. Usi **API Setup** page par neeche **"Step 2 — Add recipient"** (ya "To" wali list) milegi.
2. **"Add phone number"** karke **apna personal WhatsApp number** dalo.
3. Tumhare WhatsApp par ek **OTP code** aayega — wo wahan daal kar verify kar lo.
4. (Chaaho to 4 aur number jod sakte ho — kul **5 number** tak ki limit hai test mode me.)

## Step 6 — (Optional) Ek test message bhej kar dekho
1. Usi page par **"Send and receive messages"** section me ek sample message bhejne ka option hota hai.
2. Apne number par bhejo — WhatsApp par test number se message aa jaye to matlab Meta wala hissa sahi set hai.

## Step 7 — Pehle code ko live karo (Divu ke saath)
Webhook ke liye hamari site ka **live https address** chahiye hota hai (jaise Render wala link).
- Jab SachCheck ka naya code live deploy ho jayega, to tumhara webhook address hoga:
  **`https://<tumhari-live-site>/whatsapp/webhook`**
- Ye step deploy ke baad hi hoga — Divu tumhe exact link de dega, wahi copy karna hai.

## Step 8 — Webhook jodo (Meta dashboard me)
1. Left menu me **"WhatsApp" → "Configuration"** page kholo.
2. **"Webhook"** ke saamne **"Edit"** click karo. Do khane khulenge:
   - **Callback URL:** Step 7 wala poora link paste karo (`.../whatsapp/webhook` wala).
   - **Verify Token:** yahan ek **khud ka banaya hua secret shabd** likho — jaise koi mazboot
     password. Kuch bhi ho sakta hai, bas **yaad rakhna** aur Step 9 me server par **bilkul wahi**
     shabd dalna hai. Yahi hamari `WHATSAPP_VERIFY_TOKEN` hai.
3. **"Verify and save"** click karo. (Agar code live hai to ye turant safal ho jayega —
   yahi is baat ka saboot hai ki webhook jud gaya.)
4. Uske neeche **"Webhook fields"** ki list me **"messages"** wale field ko **Subscribe** karo.
   Bas — ab se har aane wala message hamare bot tak pahunchega.

## Step 9 — Server par 4 secret cheezein dalo (Render dashboard me)
1. Jahan SachCheck live hai (Render), wahan **Environment** / **Environment Variables** wala page kholo.
2. Ye 4 variable ek-ek karke jodo (naam bilkul aise hi likhna):
   | Variable ka naam | Value kahan se aayegi |
   |---|---|
   | `WHATSAPP_TOKEN` | Step 4 wala Temporary Access Token |
   | `WHATSAPP_PHONE_ID` | Step 4 wali Phone Number ID |
   | `WHATSAPP_VERIFY_TOKEN` | Step 8 me tumne jo secret shabd banaya tha — bilkul wahi |
   | `WHATSAPP_APP_SECRET` | Meta App ka **App Secret** — neeche wale note me tareeka diya hai |
3. Save karo — server khud restart hokar nayi settings le lega.

> 🔐 **WHATSAPP_APP_SECRET kahan milega aur kyun chahiye:**
> Meta app ke dashboard me **Settings → Basic** page par "App Secret" dikhta hai
> ("Show" par click karke Facebook password dalna pad sakta hai).
> **Kyun zaroori hai:** Iske bina koi bhi nakli webhook message bhejkar bot se
> spam bhijwa sakta hai ya Gemini ka kharcha badha sakta hai. Code ab har
> webhook POST ki `X-Hub-Signature-256` jaanch karta hai — signature sahi na
> ho to request reject (403) ho jati hai. Ye variable set na ho to jaanch
> skip ho jati hai (sirf local testing ke liye theek hai, production me NAHI).

## Step 10 — Pehla asli test
1. Apne phone se **test number par** WhatsApp message me koi purana scam message paste karke bhejo
   (jaise "aapka khata band ho jayega, OTP bhejein" type ka).
2. Kuch seconds me SachCheck bot ka **Trust Score wala reply** aa jana chahiye. 🎉
3. Phir ek UPI screenshot bhej kar bhi try karna.

---

## Baad wale steps (abhi NAHI karne — sirf jaankari ke liye)
- **Permanent Token:** Temporary token 24 ghante me expire ho jata hai. Permanent token ke liye
  Meta Business Settings me ek **"System User"** banana padta hai aur use WhatsApp app ki
  permission dekar token generate hota hai. Ye hum tab karenge jab bot roz chalana hoga —
  Divu us samay step-by-step bata dega.
- **Apna asli business number:** Test number Meta ka hota hai. SachCheck ka **khud ka number**
  jodne ke liye business verification (kuch documents) lagega — ye public launch ke time ka kaam hai.
- **5 logo ki limit:** Test mode me sirf 5 verified number hi bot se baat kar sakte hain.
  Sab ke liye kholne ke liye Meta ki app review process hoti hai — launch ke time ki baat hai.
