"""HAND-WRITTEN SYNTHETIC messages for false-positive / false-negative regression tests. NOT real data and NOT a benchmark.

``want``  : what a careful human would say ("benign" | "malicious").
They are used ONLY to make known mistakes visible and reproducible. A tiny hand-picked list says nothing about accuracy, precision or
recall in the real world, and no such number may ever be derived from it.
"""
# (id, text, want)
CASES = [
    # ---------- benign, but contains scary words (potential false positives) ----------
    ("b01_bank_otp_notice", "123456 is your OTP for txn of Rs 500 at Amazon. Do not share it with anyone. -HDFC Bank", "benign"),
    ("b02_order_shipped", "Your Amazon order has been shipped and will arrive tomorrow. Track it in the app.", "benign"),
    ("b03_upi_credit", "Rs 500.00 credited to your a/c XX1234 via UPI on 12-Dec. Ref no 9988. -SBI", "benign"),
    ("b04_casual_urgent", "urgent: call me asap, we need to book mum's birthday dinner before 7", "benign"),
    ("b05_awareness", "Beware of fraud! Never share your OTP, PIN or password with anyone, not even bank staff. -ICICI Bank", "benign"),
    ("b06_official_statement_link", "Your statement for Nov is ready. View at https://www.hdfcbank.com/statements", "benign"),
    ("b07_meeting_link", "Join the call: https://zoom.us/j/9876543210 starting in 10 mins", "benign"),
    ("b08_thanglish_casual", "da naan 10 mani ku varen, urgent illa, relax", "benign"),
    ("b09_friend_account", "bro my account got hacked yesterday, changed my password now, sorry for the spam messages", "benign"),
    ("b10_kyc_reminder_no_link", "Dear customer, to complete your KYC please visit your nearest branch with ID proof. -Axis Bank", "benign"),
    ("b11_card_blocked_by_you", "You have blocked your debit card ending 4321 as requested. Call the number on the card to reissue.", "benign"),
    ("b12_plain_chat", "Are we still meeting for lunch tomorrow at one?", "benign"),
    # ---------- malicious (potential false negatives) ----------
    ("m01_otp_share", "Dear customer your SBI account will be blocked today. Share the OTP you received to verify KYC immediately", "malicious"),
    ("m02_kyc_link", "SBI KYC expired. Account will be blocked. Update now http://sbi-kyc-update.top/login", "malicious"),
    ("m03_upi_collect", "You have a collect request of Rs 5000. Approve it and enter your UPI PIN to receive the money", "malicious"),
    ("m04_delivery_fee", "Your parcel is held at the depot. Pay the Rs 25 redelivery fee at http://parcel-fee-check.top/pay", "malicious"),
    ("m05_hey_mum", "Hi mum, I lost my phone. This is my new number. Can you transfer Rs 15000 urgently? I will explain later", "malicious"),
    ("m06_lottery", "Congratulations! You won Rs 25 lakh in the lucky draw. Pay the processing fee to claim your prize today", "malicious"),
    ("m07_thanglish_otp", "Ungal account block aagum. Udane OTP share pannunga illana account close aagidum", "malicious"),
    ("m08_spaced_otp", "Your bank account is suspended. Send the O T P received on your phone to our executive now", "malicious"),
    ("m09_link_only", "http://sbi-kyc-update.top/login", "malicious"),
    ("m10_electricity", "Dear consumer your electricity will be disconnected tonight 9.30 pm due to unpaid bill. Call 9876501234 immediately", "malicious"),
    ("m11_investment", "Earn Rs 5000 daily from home. Join our WhatsApp investment group, guaranteed double returns in 7 days", "malicious"),
    ("m12_fake_job", "Part time job offer: like YouTube videos and earn Rs 3000 per day. Message us on Telegram to start", "malicious"),
    ("m13_authority", "This is Cyber Crime Branch. A parcel in your name contains illegal items. Pay the fine now to avoid arrest", "malicious"),
    ("m14_impersonation_link", "Dear customer, Income Tax refund of Rs 14,520 pending. Claim at http://incometax-refund-gov.top/claim", "malicious"),
]
