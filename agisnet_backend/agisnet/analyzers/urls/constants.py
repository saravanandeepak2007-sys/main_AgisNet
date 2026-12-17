"""Static lists. Matching is by exact host or dot-boundary suffix."""
SHORTENER_DOMAINS = frozenset({
    "bit.ly", "bitly.com", "bit.do", "tinyurl.com", "tiny.cc", "t.co", "goo.gl", "ow.ly", "is.gd", "v.gd", "buff.ly",
    "rebrand.ly", "cutt.ly", "shorturl.at", "t.ly", "rb.gy", "s.id", "lnkd.in", "fb.me", "amzn.to", "adf.ly",
    "mcaf.ee", "soo.gd", "clck.ru", "u.to", "1url.com", "shorte.st", "ouo.io", "tny.im", "short.io", "shrtco.de",
    "trib.al", "dlvr.it", "ift.tt", "j.mp", "po.st", "snip.ly", "qr.ae", "bl.ink", "youtu.be", "wp.me", "g.co",
    "tr.im", "x.co", "yourls.org", "smarturl.it", "linktr.ee", "lnk.to", "cli.gs", "urlz.fr", "han.gl", "hyperurl.co",
})

# Dangerous / non-web schemes: reported but never shared.
UNSUPPORTED_SCHEMES = frozenset({"javascript", "data", "vbscript", "file", "intent", "blob", "about", "ms-msdt"})
WEB_SCHEMES = frozenset({"http", "https", "ftp", "ftps"})
DEFAULT_PORTS = {"http": 80, "https": 443, "ftp": 21, "ftps": 990}

# TLDs recognised for scheme-less ("bare") domains such as "bit.ly/abc". Deliberately an allow-list so that
# "file.py", "e.g.", "3.5" or "U.S" are not mistaken for links. zip/mov are omitted (file extensions).
BARE_TLDS = frozenset("""
com net org edu gov mil int info biz name pro mobi asia tel
in co io me ly gl app dev xyz top online site store shop club live link click page ws cc tv us uk de fr ru cn jp br
au ca it es nl se no ch pl eu ng za pk bd lk np ae sa id my sg ph vn th kr tw hk nz ie be at dk fi pt gr tr mx ar cl
tk ml ga cf gq icu vip cyou rest buzz work support cloud tech digital fun space website email world today life
bank finance money pay loan win bid review date download stream press news agency center solutions services
""".split())

PRIVATE_TLDS = frozenset({
    "localhost", "local", "internal", "lan", "home", "corp", "intranet", "private", "test", "example", "invalid",
    "onion", "arpa", "localdomain", "home.arpa",
})

TRACKING_PARAMS = frozenset({
    "fbclid", "gclid", "gclsrc", "dclid", "msclkid", "mc_eid", "mc_cid", "igshid", "yclid", "twclid", "_ga", "_gl",
    "ttclid", "li_fat_id", "wbraid", "gbraid", "ref_src", "vero_id",
})
TRACKING_PREFIXES = ("utm_",)

# words (split from a parameter name) that mark its value as sensitive -> kind
SENSITIVE_WORDS = {
    "otp": "otp", "pin": "otp", "passcode": "otp", "code": "otp", "mpin": "otp", "cvv": "card", "cvc": "card", "card": "card",
    "email": "email", "mail": "email", "emailid": "email", "phone": "phone", "mobile": "phone", "msisdn": "phone",
    "tel": "phone", "contact": "phone", "whatsapp": "phone",
    "token": "token", "jwt": "token", "bearer": "token", "auth": "token", "authorization": "token", "session": "token",
    "sessionid": "token", "sid": "token", "jsessionid": "token", "phpsessid": "token", "signature": "token",
    "sig": "token", "hmac": "token", "apikey": "token", "key": "token", "ticket": "token", "nonce": "token",
    "csrf": "token", "xsrf": "token", "state": "token", "sas": "token", "credential": "token", "cred": "token",
    "password": "secret", "passwd": "secret", "pwd": "secret", "pass": "secret", "secret": "secret",
    "user": "identifier", "username": "identifier", "uid": "identifier", "userid": "identifier", "login": "identifier",
    "account": "identifier", "acct": "identifier", "aadhaar": "identifier", "aadhar": "identifier", "pan": "identifier",
    "ssn": "identifier", "upi": "identifier", "vpa": "identifier", "iban": "identifier", "customer": "identifier",
    "cust": "identifier", "cif": "identifier", "name": "identifier", "dob": "identifier", "address": "identifier",
}
