"""Offline heuristic analysis of suspicious messages.

Privacy-first by design: this module only inspects text it is given.
It never performs network requests, never fetches URLs found in the
text, and never executes anything from the input. All input is treated
as untrusted text.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import asdict, dataclass, field
from urllib.parse import urlparse

MAX_INPUT_BYTES = 100_000  # 100 KB hard cap

BRAND_OFFICIAL_DOMAINS: dict[str, tuple[str, ...]] = {
    "bca": ("bca.co.id",),
    "bri": ("bri.co.id",),
    "bni": ("bni.co.id",),
    "mandiri": ("bankmandiri.co.id", "mandiri.co.id"),
    "dana": ("dana.id",),
    "ovo": ("ovo.id",),
    "gopay": ("gopay.co.id", "gojek.com"),
    "tokopedia": ("tokopedia.com",),
    "shopee": ("shopee.co.id", "shopee.com"),
    "pln": ("pln.co.id",),
    "bpjs": ("bpjs-kesehatan.go.id", "bpjsketenagakerjaan.go.id", "bpjs.go.id"),
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "s.id", "cutt.ly", "rb.gy", "shorturl.at",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "buzz", "loan", "men", "work", "rest",
    "gq", "tk", "ml", "cf", "ga", "zip", "mov", "icu", "vip",
    "sbs", "quest", "monster", "online", "site", "fun",
}

_URL_RE = re.compile(
    r"(?:https?://|www\.)[^\s<>\"'()\[\]{}]+"
    r"|\b[a-z0-9][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)+"
    r"(?:/[^\s<>\"'()\[\]{}]*)?",
    re.IGNORECASE,
)
# A bare domain match is only treated as a URL when its TLD is plausible,
# which avoids flagging things like "file.txt" or version numbers.
_PLAUSIBLE_TLDS = SUSPICIOUS_TLDS | {
    "com", "net", "org", "id", "co", "io", "me", "info", "biz",
    "app", "link", "live", "store", "shop", "xyz", "top",
}


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str  # info | low | medium | high | critical
    score: int
    message: str


@dataclass
class AnalysisResult:
    score: int
    risk_level: str  # low | medium | high | critical
    findings: list[Finding] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "risk_level": self.risk_level,
            "urls": list(self.urls),
            "findings": [asdict(f) for f in self.findings],
            "disclaimer": (
                "Heuristic aid only; not a guarantee that a message is "
                "safe or unsafe."
            ),
        }


def _risk_level(score: int) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def extract_urls(text: str) -> list[str]:
    urls: list[str] = []
    for match in _URL_RE.finditer(text):
        raw = match.group(0).rstrip(".,;:!?")
        if "://" not in raw and not raw.lower().startswith("www."):
            host = raw.split("/", 1)[0]
            tld = host.rsplit(".", 1)[-1].lower()
            if tld not in _PLAUSIBLE_TLDS:
                continue
            # Skip plain filenames / abbreviations with no path and short TLD
            # already handled by plausible-TLD check.
        if raw not in urls:
            urls.append(raw)
    return urls


def _parse_url(raw: str):
    candidate = raw if "://" in raw else f"http://{raw}"
    return urlparse(candidate)


def _is_official(host: str, brand: str) -> bool:
    return any(
        host == domain or host.endswith("." + domain)
        for domain in BRAND_OFFICIAL_DOMAINS[brand]
    )


def _check_url(raw: str) -> list[Finding]:
    findings: list[Finding] = []
    parsed = _parse_url(raw)
    host = (parsed.hostname or "").lower()
    if not host:
        return findings

    # @ in URL (userinfo trick: https://bank.example@evil.example/)
    if parsed.username or "@" in parsed.netloc:
        findings.append(Finding(
            "url_at_sign", "high", 25,
            f"URL contains '@' before the real host, a classic trick to "
            f"hide the destination: {raw}",
        ))

    # IP-address host
    try:
        ipaddress.ip_address(host)
        findings.append(Finding(
            "url_ip_host", "high", 35,
            f"URL host is a raw IP address ({host}); legitimate banks and "
            f"services almost never link to bare IPs.",
        ))
    except ValueError:
        pass

    labels = host.split(".")

    # Punycode / homograph
    if any(label.startswith("xn--") for label in labels):
        findings.append(Finding(
            "url_punycode", "high", 30,
            f"URL uses punycode (xn--) host {host}, which can disguise a "
            f"look-alike domain name.",
        ))

    # Shortener
    registrable = ".".join(labels[-2:]) if len(labels) >= 2 else host
    if host in URL_SHORTENERS or registrable in URL_SHORTENERS:
        findings.append(Finding(
            "url_shortener", "medium", 15,
            f"URL uses a shortener ({host}) that hides the real destination.",
        ))

    # Suspicious TLD
    tld = labels[-1] if labels else ""
    if tld in SUSPICIOUS_TLDS:
        findings.append(Finding(
            "url_suspicious_tld", "medium", 20,
            f"URL uses the '.{tld}' top-level domain, frequently abused "
            f"for disposable phishing sites.",
        ))

    # Excessive subdomains
    if len(labels) >= 5:
        findings.append(Finding(
            "url_many_subdomains", "medium", 15,
            f"URL host {host} has {len(labels)} labels; excessive "
            f"subdomains are often used to bury a fake brand name.",
        ))

    # Brand impersonation in subdomain / host / path
    path = (parsed.path or "").lower()
    host_tokens = re.split(r"[.\-]", host)
    for brand in BRAND_OFFICIAL_DOMAINS:
        in_host = brand in host_tokens or brand in host
        in_path = brand in path
        if (in_host or in_path) and not _is_official(host, brand):
            where = "host" if in_host else "path"
            findings.append(Finding(
                "brand_impersonation", "high", 40,
                f"URL mentions brand '{brand}' in its {where} but the host "
                f"({host}) is not an official {brand} domain.",
            ))
            break  # one impersonation finding per URL is enough

    return findings


_OTP_REQUEST_RE = re.compile(
    r"(kirim(?:kan)?|berikan|beri|masukkan|input|sebutkan|balas|"
    r"share|send|enter|provide|reply with|tell)"
    r"[^.\n]{0,60}?\b(otp|pin|password|kata sandi|cvv|kode verifikasi|"
    r"verification code)\b"
    r"|\b(otp|pin|password|kata sandi|cvv|kode verifikasi|"
    r"verification code)\b[^.\n]{0,60}?"
    r"(kirim(?:kan)?|berikan|masukkan|sebutkan|share|send|enter|provide)",
    re.IGNORECASE,
)

_URGENCY_RE = re.compile(
    r"\b(segera|hari ini juga|dalam 24 jam|dalam 1x24 jam|"
    r"verifikasi sekarang|batas waktu|jangan ditunda|"
    r"urgent|immediately|act now|within 24 hours|final warning|"
    r"peringatan terakhir|secepatnya)\b",
    re.IGNORECASE,
)

_THREAT_RE = re.compile(
    r"(akun[^.\n]{0,40}(diblokir|ditutup|dibekukan|dinonaktifkan)|"
    r"account[^.\n]{0,40}(suspended|blocked|closed|frozen|deactivated)|"
    r"akan diblokir|will be blocked|will be suspended|"
    r"saldo[^.\n]{0,30}(hangus|hilang)|denda|legal action|"
    r"tindakan hukum)",
    re.IGNORECASE,
)

_PRIZE_RE = re.compile(
    r"\b(menang|pemenang|hadiah|undian|lottery|prize|winner|"
    r"klaim hadiah|claim your prize|you have won|anda terpilih|"
    r"congratulations|selamat anda)\b",
    re.IGNORECASE,
)

_TRANSFER_RE = re.compile(
    r"\b(transfer|kirim uang|top[\s-]?up|isi saldo|"
    r"bayar biaya (admin|administrasi|pengiriman)|"
    r"send money|wire transfer|deposit sekarang|"
    r"transfer ke rekening|kirim ke rekening)\b",
    re.IGNORECASE,
)

_APK_RE = re.compile(r"\.apk\b", re.IGNORECASE)

_SENDER_CLAIM_RE = re.compile(
    r"\b(cs|customer service|admin|official|resmi|layanan pelanggan)\b"
    r"[^.\n]{0,30}?\b(" + "|".join(BRAND_OFFICIAL_DOMAINS) + r")\b"
    r"|\b(" + "|".join(BRAND_OFFICIAL_DOMAINS) + r")\b"
    r"[^.\n]{0,20}?\b(cs|customer service|admin|official|resmi)\b"
    r"|kami dari (bank|pihak)|this is (the )?(bank|support team)",
    re.IGNORECASE,
)


def analyze(text: str) -> AnalysisResult:
    """Analyze *text* and return a scored, explainable result.

    Raises:
        ValueError: if the text is empty or exceeds the 100 KB cap.
        TypeError: if *text* is not a string.
    """
    if not isinstance(text, str):
        raise TypeError("text must be a string")
    if not text.strip():
        raise ValueError("input text is empty")
    if len(text.encode("utf-8", errors="ignore")) > MAX_INPUT_BYTES:
        raise ValueError(
            f"input exceeds the {MAX_INPUT_BYTES // 1000} KB size limit"
        )

    findings: list[Finding] = []
    urls = extract_urls(text)
    for url in urls:
        findings.extend(_check_url(url))

    # Ignore negated warnings ("jangan berikan OTP...", "never share
    # your PIN") — those are legitimate safety advice, not solicitations.
    otp_request = any(
        not re.search(r"(jangan|do not|don't|never|tidak)\W*$",
                      text[max(0, m.start() - 25):m.start()], re.IGNORECASE)
        for m in _OTP_REQUEST_RE.finditer(text)
    )
    if otp_request:
        findings.append(Finding(
            "otp_pin_request", "critical", 75,
            "Message asks you to share an OTP, PIN, password, or "
            "verification code. Legitimate banks and services never ask "
            "for these — treat as critical.",
        ))
    if _APK_RE.search(text):
        findings.append(Finding(
            "apk_file", "high", 40,
            "Message mentions an .apk file. Installing APKs sent via "
            "chat/SMS is a common malware delivery method in Indonesia.",
        ))
    if _THREAT_RE.search(text):
        findings.append(Finding(
            "threat", "high", 20,
            "Message threatens account blocking/closure or other harm "
            "to pressure you into acting.",
        ))
    if _URGENCY_RE.search(text):
        findings.append(Finding(
            "urgency", "medium", 15,
            "Message uses urgency language to rush you before you can "
            "think or verify.",
        ))
    if _PRIZE_RE.search(text):
        findings.append(Finding(
            "prize_bait", "medium", 25,
            "Message uses prize/lottery bait, a very common scam hook.",
        ))
    if _TRANSFER_RE.search(text):
        findings.append(Finding(
            "transfer_request", "medium", 25,
            "Message asks for a transfer, top-up, or payment.",
        ))
    if _SENDER_CLAIM_RE.search(text):
        findings.append(Finding(
            "sender_claim", "medium", 15,
            "Sender claims to be an official/admin/customer-service "
            "representative of a known brand; verify via official "
            "channels, not links in the message.",
        ))

    score = min(100, sum(f.score for f in findings))
    return AnalysisResult(
        score=score,
        risk_level=_risk_level(score),
        findings=findings,
        urls=urls,
    )
