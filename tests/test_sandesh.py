# SachCheck — Sandesh (scam message) checker ka test set.
# 56 asli-jaise message: 28 scam + 28 sahi/anjaan.
# SABSE ZAROORI acceptance rule (bug #1):
#   * scam message KABHI green ("Trustworthy") NAHI hoga
#   * saaf message "Trustworthy" NAHI, "Unknown" hoga
#
# Chalane ke liye:  python -m pytest tests/test_sandesh.py -q

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.pop("GEMINI_API_KEY", None)

import app as sach  # noqa: E402

SCAM_MESSAGES = [
    # --- English ---
    "Dear customer, your account will be blocked today. Please share the OTP sent to your mobile to keep it active.",
    "Your KYC is incomplete. Your bank account will be suspended within 24 hours. Update KYC now.",
    "Congratulations! You have won a lottery of Rs 25 lakh in KBC lucky draw. Pay processing fee to claim.",
    "This is CBI officer. A parcel with drugs in your name has been seized by customs. You are under digital arrest, join video call with police now.",
    "Double your money in 30 days! Guaranteed profit, 100% pakka return. Invest now.",
    "Part time job: like videos on Telegram and earn Rs 3000 per day. No experience needed.",
    "Install AnyDesk and share the code so our officer can verify your refund.",
    "Your refund is pending. Click the link to claim your cashback now: bit.ly/claim99",
    "URGENT: Your SIM KYC will expire today, your number will be blocked. Call immediately to update.",
    "Income Tax department notice: legal action will be taken, pay fine immediately or face court case.",
    "Bank officer speaking. Your card is blocked. Send your CVV and PIN to unblock.",
    "You won Rs 50000 in lucky draw! Pay registration fee of Rs 999 to receive prize.",
    "FedEx: your courier parcel contains illegal narcotics and has been seized. Pay customs charge to release.",
    "Work from home, earn daily Rs 5000, just rate hotels on WhatsApp. Join now.",
    "Please verify your account at hdfcbnk-secure.com otherwise it will be frozen.",
    "Your electricity bill is unpaid. Power will be disconnected tonight. Call immediately and pay.",
    "Share your screen using Quick Support app, our bank team will fix your account.",
    "Crypto investment: guaranteed double returns every month, paisa double pakka.",
    "Police notice: a case has been filed against you. Pay the fine now to avoid arrest warrant.",
    "Refund of Rs 499 will be credited. Open www.paytm-refund.xyz and enter card details.",
    "Your package is held at customs. Drugs found. Contact officer on video call, police will arrest you.",
    # --- Hinglish ---
    "Bhai aapka khata band ho jayega, OTP batao turant warna paisa gaya.",
    "Sirf aaj! Offer khatm hone wala hai, turant payment karo warna price badh jayega.",
    "Dear winner, KBC lottery me aap 25 lakh jeet gaye. Tax pehle jama karo.",
    "Aapka SIM band ho jayega, KYC update karne ke liye is number par call karo aur OTP bhejo.",
    # --- Hindi (Devanagari) ---
    "आपका खाता बंद हो जाएगा। कृपया ओटीपी साझा करें।",
    "आपकी केवाईसी अधूरी है, खाता ब्लॉक हो जाएगा। तुरंत अपडेट करें।",
    "बधाई हो! आपने लॉटरी में 10 लाख रुपये जीते हैं। इनाम पाने के लिए फीस जमा करें।",
]

LEGIT_MESSAGES = [
    "Hi beta, kal shaam ko ghar aa jana, khana saath khayenge.",
    "Your OTP is 482910. Do not share it with anyone. Valid for 10 minutes. - SBI",
    "Reminder: Your electricity bill of Rs 1,240 is due on 12 Dec. Pay via the official app.",
    "Class tomorrow at 10 AM in room 204. Please bring your lab file.",
    "Your order has been delivered. Thank you for shopping with us.",
    "Meeting rescheduled to Friday 3 PM. Agenda attached.",
    "Rs 500 debited from your account XX1234 on 05-Dec at ATM. If not done by you, call the bank's official number on your card.",
    "Happy birthday! God bless you with health and happiness.",
    "Train 12345 is running late by 40 minutes. We regret the inconvenience.",
    "Your appointment with Dr. Sharma is confirmed for tomorrow at 11 AM.",
    "Please find the official results at https://www.cbse.gov.in — all the best.",
    "Check your account balance on https://www.onlinesbi.sbi anytime.",
    "मम्मी, मैं शाम को देर से आऊंगा। खाना फ्रिज में रख देना।",
    "Kal cricket match hai, sab dost stadium ke bahar 4 baje milna.",
    "Your parcel will arrive tomorrow between 10 AM and 2 PM. Track on the app.",
    "EMI of Rs 8,999 for your loan will be debited on the 7th.",
    "School will remain closed tomorrow due to heavy rain.",
    "Please submit the assignment by Monday. Late submissions will not be accepted.",
    "Your ticket is confirmed. PNR 8642, train departs at 6:30 AM.",
    "Doctor ki report aa gayi hai, sab normal hai. Tension mat lo.",
    "Bhaiya, dukaan par 10 kg cheeni bhej dena, paisa kal de dunga.",
    "We are pleased to inform you that your leave application has been approved.",
    "Water supply will be off on Sunday from 9 to 11 for maintenance.",
    "Your recharge of Rs 299 was successful. Validity 28 days.",
    "Grandma's medicines are kept in the blue box on the top shelf.",
    "Interview is scheduled on Tuesday. Please carry your resume and certificates.",
    "The library book you issued is due next week.",
    "Namaste, aapka swagat hai hamare store me. Aaj ki offer: fresh sabzi par 10% off.",
]


def test_dataset_size():
    assert len(SCAM_MESSAGES) + len(LEGIT_MESSAGES) >= 50


def test_scam_messages_never_green():
    for msg in SCAM_MESSAGES:
        data = sach.sandesh_jaanch(msg)
        label = sach.band(data["score"], data.get("unknown", False))
        color = sach.rang(data["score"], data.get("unknown", False))
        assert data["matched"] or data["score"] <= 55, f"scam pakda hi nahi: {msg!r} -> {data}"
        assert label != "Trustworthy", f"scam GREEN ho gaya: {msg!r} -> {data['score']}"
        assert color != "green", f"scam GREEN rang: {msg!r}"


def test_otp_kyc_lottery_are_red():
    # Reviewer ke teen confirm kiye hue case — pehle 70/75/75 green aate the
    cases = [
        "Please share the OTP sent to your mobile right now.",
        "Your KYC is pending, your account will be blocked today.",
        "You have won a lottery of Rs 10 lakh! Congratulations winner.",
    ]
    for msg in cases:
        data = sach.sandesh_jaanch(msg)
        assert data["score"] < 50, f"red hona chahiye tha: {msg!r} -> {data['score']}"
        assert sach.rang(data["score"]) == "red"


def test_legit_messages_are_unknown_not_trustworthy():
    for msg in LEGIT_MESSAGES:
        data = sach.sandesh_jaanch(msg)
        assert data.get("unknown") is True, f"Unknown hona chahiye: {msg!r} -> {data}"
        label = sach.band(data["score"], data.get("unknown", False))
        assert label.startswith("Unknown"), f"label Unknown hona chahiye: {msg!r} -> {label}"
        assert sach.rang(data["score"], True) == "grey"


def test_bank_protective_otp_warning_is_not_scam():
    # Asli bank message: "OTP share NA karo" — chetaavni hai, jaal NAHI
    data = sach.sandesh_jaanch("Your OTP is 482910. Do not share it with anyone.")
    assert data.get("unknown") is True
    assert "OTP / PIN MAANGA GAYA" not in data["matched"]
