"""Shows URL extraction + sanitisation on FAKE messages. Run: python -m agisnet.tools.url_demo"""
from __future__ import annotations

from ..analyzers.urls import extract_urls

SAMPLES = [
    ("sms", "SBI: KYC expires today! Update at hxxps://sbi-kyc-update[.]com/login?otp=482913&email=ravi@example.com&utm_source=sms or call 9876543210"),
    ("sms", "Parcel held. Pay Rs 20: bit.ly/3xYz9Ab and http://203.0.113.9:8080/pay, details www.dtdc-track.in/t?id=AB123"),
    ("sms", "Open http://192.168.1.1/admin?token=abc or https://google.com@evil.com/signin#access_token=zzz"),
    ("sms", "Login https://münchen-bank.de/ü?next=https%3A%2F%2Fb.com%2Fp%3Fsession%3DAbCd1234EfGh5678IjKl9012 (urgent)."),
    ("email", '<a href="https://shop.example.org/r/AbCd1234EfGh5678IjKl9012?a=1&amp;b=2">Track</a> help@shop.com'),
]


def main() -> None:
    for kind, text in SAMPLES:
        print(f"\n[{kind}] {text}")
        out = extract_urls(text, kind)
        for u in out.urls:
            r = u.result
            print(f"  -> {r.sanitized_url}")
            print(f"     share={r.share.status.value} submit={r.share.submit_allowed} reasons={r.share.reasons} id={r.url_id}")
            print(f"     flags={[f.value for f in r.flags]} redacted={[(d.location, d.kind.value, d.name) for d in r.redactions]}")


if __name__ == "__main__":
    main()
