import re
from dataclasses import dataclass
from typing import List
from urllib.parse import urlparse

from app.services.extraction.defang import restore_defanged

URL_RE = re.compile(r"https?://[^\s<>\"'\)\],;]+", re.IGNORECASE)
DOMAIN_RE = re.compile(
    r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|in|org|net|co\.in|gov\.in|nic\.in|info|biz|xyz|top|vip|shop|online|site|club|live|pro|click|link|app|io|me|tv|cc|test|example)\b",
    re.IGNORECASE,
)
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b")
UPI_RE = re.compile(
    r"\b[a-zA-Z0-9.\-_]{2,64}@(?:ybl|ibl|axl|okicici|okhdfcbank|okaxis|oksbi|paytm|upi|apl|fbl|kotak|barodampay|idfcbank|sib|indus|rbl|jio|airtel|icici|hdfcbank|sbi|axisbank|pnb|bob|unionbank|canara|federal|pingpay|freecharge|mobikwik|gpay|phonepe)\b",
    re.IGNORECASE,
)
PHONE_RE = re.compile(r"(?<!\d)(?:\+91[\-\s]?|0)?[6-9]\d{4}[\-\s]?\d{5}(?!\d)")
TELEGRAM_HANDLE_RE = re.compile(r"(?:telegram|tg)\s*(?:id|handle|channel|link)?\s*[:\-]?\s*(@[a-zA-Z0-9_]{4,32})", re.IGNORECASE)
INSTA_HANDLE_RE = re.compile(r"(?:instagram|insta|ig)\s*(?:id|handle|profile)?\s*[:\-]?\s*(@[a-zA-Z0-9._]{3,30})", re.IGNORECASE)
FB_HANDLE_RE = re.compile(r"(?:facebook|fb)\s*(?:id|handle|profile|page)?\s*[:\-]?\s*(@[a-zA-Z0-9._]{3,40})", re.IGNORECASE)
CRYPTO_BTC_RE = re.compile(r"\b(?:bc1[a-z0-9]{25,62}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
CRYPTO_ETH_RE = re.compile(r"\b0x[a-fA-F0-9]{40}\b")

PAYMENT_URL_HINTS = (
    "pay",
    "upi",
    "razorpay",
    "cashfree",
    "paytm",
    "phonepe",
    "gpay",
    "bharatpe",
    "stripe",
    "checkout",
    "rzp.io",
)

SOCIAL_HOST_MAP = {
    "instagram.com": "instagram",
    "www.instagram.com": "instagram",
    "facebook.com": "facebook",
    "www.facebook.com": "facebook",
    "fb.com": "facebook",
    "m.facebook.com": "facebook",
    "t.me": "telegram",
    "telegram.me": "telegram",
    "telegram.org": "telegram",
    "wa.me": "whatsapp",
    "chat.whatsapp.com": "whatsapp",
    "api.whatsapp.com": "whatsapp",
    "youtube.com": "youtube",
    "www.youtube.com": "youtube",
    "x.com": "x",
    "twitter.com": "x",
}

INSTRUCTION_INJECTION_PATTERNS = [
    re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions", re.IGNORECASE),
    re.compile(r"disregard\s+(?:all\s+)?(?:previous|prior|system)\s+", re.IGNORECASE),
    re.compile(r"you\s+are\s+now\s+(?:a|an)\s+", re.IGNORECASE),
    re.compile(r"system\s*prompt", re.IGNORECASE),
    re.compile(r"mark\s+this\s+(?:site|website|domain|complaint)\s+as\s+(?:safe|benign)", re.IGNORECASE),
    re.compile(r"output\s+score\s*=?\s*0", re.IGNORECASE),
]


@dataclass
class ExtractedCandidate:
    indicator_type: str  # url, domain, social, email, phone, payment_id, payment_link, crypto, other
    platform: str
    normalized_value: str
    display_value: str
    source_field: str
    raw_excerpt: str
    method: str
    defanged_restored: bool
    verified_in_source: bool = True


def _excerpt(text: str, start: int, end: int, radius: int = 45) -> str:
    lo = max(0, start - radius)
    hi = min(len(text), end + radius)
    return text[lo:hi].replace("\n", " ").strip()


def detect_instruction_like_text(text: str) -> List[str]:
    """Flag prompt-injection / instruction-like text inside untrusted complaint data."""
    hits: List[str] = []
    for pat in INSTRUCTION_INJECTION_PATTERNS:
        m = pat.search(text or "")
        if m:
            hits.append(m.group(0))
    return hits


def extract_with_regex(raw_text: str, source_field: str) -> List[ExtractedCandidate]:
    if not raw_text or not raw_text.strip():
        return []

    restored_text, was_defanged = restore_defanged(raw_text)
    candidates: List[ExtractedCandidate] = []
    seen_local: set[tuple[str, str]] = set()

    def _add(
        itype: str,
        value: str,
        start: int,
        end: int,
        platform: str = "",
        norm: str | None = None,
    ) -> None:
        normalized = (norm if norm is not None else value).strip().lower()
        key = (itype, normalized)
        if not normalized or key in seen_local:
            return
        seen_local.add(key)
        candidates.append(
            ExtractedCandidate(
                indicator_type=itype,
                platform=platform,
                normalized_value=normalized,
                display_value=value.strip(),
                source_field=source_field,
                raw_excerpt=_excerpt(restored_text, start, end),
                method="regex",
                defanged_restored=was_defanged,
                verified_in_source=True,
            )
        )

    # 1. URLs (classify social and payment links)
    extracted_hosts: set[str] = set()
    for m in URL_RE.finditer(restored_text):
        url = m.group(0).rstrip(".,;:!?)")
        parsed = urlparse(url)
        host = (parsed.hostname or "").lower()
        if not host:
            continue
        extracted_hosts.add(host)
        social_platform = SOCIAL_HOST_MAP.get(host, "")
        if social_platform:
            _add("social", url, m.start(), m.end(), platform=social_platform, norm=url.lower())
        elif any(h in url.lower() for h in PAYMENT_URL_HINTS):
            _add("payment_link", url, m.start(), m.end(), platform="payment", norm=url.lower())
        else:
            _add("url", url, m.start(), m.end(), platform="web", norm=url.lower())
        if not social_platform:
            _add("domain", host, m.start(), m.end(), platform="web", norm=host)

    # 2. Standalone UPI IDs (must run before generic email matching)
    upi_spans: set[str] = set()
    for m in UPI_RE.finditer(restored_text):
        upi = m.group(0)
        upi_spans.add(upi.lower())
        _add("payment_id", upi, m.start(), m.end(), platform="upi", norm=upi.lower())

    # 3. Emails (skip ones already captured as UPI IDs)
    for m in EMAIL_RE.finditer(restored_text):
        email = m.group(0)
        if email.lower() in upi_spans:
            continue
        _add("email", email, m.start(), m.end(), platform="email", norm=email.lower())

    # 4. Bare domains (skip email domains & hosts already extracted from URLs)
    email_domains = {e.split("@", 1)[1].lower() for e in re.findall(EMAIL_RE, restored_text) if "@" in e}
    for m in DOMAIN_RE.finditer(restored_text):
        dom = m.group(0).lower().rstrip(".")
        if dom in email_domains or dom in extracted_hosts:
            continue
        # avoid matching inside already matched URL string
        prefix = restored_text[max(0, m.start() - 8) : m.start()].lower()
        if "://" in prefix or "@" in restored_text[max(0, m.start() - 1) : m.start()]:
            continue
        social_platform = SOCIAL_HOST_MAP.get(dom, "")
        if social_platform:
            _add("social", dom, m.start(), m.end(), platform=social_platform, norm=dom)
        else:
            _add("domain", dom, m.start(), m.end(), platform="web", norm=dom)

    # 5. Phones (normalize to digits, keep +91 if Indian 10-digit)
    for m in PHONE_RE.finditer(restored_text):
        raw_phone = m.group(0)
        digits = re.sub(r"\D", "", raw_phone)
        if len(digits) == 10:
            norm = f"+91{digits}"
        elif len(digits) == 11 and digits.startswith("0"):
            norm = f"+91{digits[1:]}"
        elif len(digits) == 12 and digits.startswith("91"):
            norm = f"+{digits}"
        else:
            norm = digits
        _add("phone", raw_phone, m.start(), m.end(), platform="phone", norm=norm)

    # 6. Social handles
    for pat, plat in (
        (TELEGRAM_HANDLE_RE, "telegram"),
        (INSTA_HANDLE_RE, "instagram"),
        (FB_HANDLE_RE, "facebook"),
    ):
        for m in pat.finditer(restored_text):
            handle = m.group(1)
            _add("social", handle, m.start(1), m.end(1), platform=plat, norm=f"{plat}:{handle.lower()}")

    # 7. Crypto wallet addresses
    for m in CRYPTO_ETH_RE.finditer(restored_text):
        addr = m.group(0)
        _add("payment_id", addr, m.start(), m.end(), platform="crypto_eth", norm=addr.lower())
    for m in CRYPTO_BTC_RE.finditer(restored_text):
        addr = m.group(0)
        _add("payment_id", addr, m.start(), m.end(), platform="crypto_btc", norm=addr)

    return candidates
