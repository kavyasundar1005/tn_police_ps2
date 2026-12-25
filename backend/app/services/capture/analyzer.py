import re
from typing import Any, Dict, List

from bs4 import BeautifulSoup, Comment

from app.services.extraction.regex_extractor import detect_instruction_like_text

SUSPICIOUS_CLAIM_PATTERNS = [
    re.compile(r"guaranteed\s+(?:returns?|profit|income)", re.IGNORECASE),
    re.compile(r"double\s+your\s+money", re.IGNORECASE),
    re.compile(r"100%\s+(?:safe|risk[- ]?free|profit)", re.IGNORECASE),
    re.compile(r"urgent\s+(?:payment|action|kyc|verification)", re.IGNORECASE),
    re.compile(r"account\s+(?:will\s+be\s+)?(?:blocked|suspended|frozen)", re.IGNORECASE),
    re.compile(r"limited\s+time\s+offer", re.IGNORECASE),
]

HIDDEN_STYLE_RE = re.compile(
    r"(display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b|font-size\s*:\s*0)",
    re.IGNORECASE,
)


def analyze_html_passive(html: str) -> Dict[str, Any]:
    """Passively analyze untrusted HTML for forms, contacts, suspicious claims, and hidden text."""
    soup = BeautifulSoup(html or "", "html.parser")
    title = soup.title.string.strip() if soup.title and soup.title.string else ""

    forms: List[Dict[str, Any]] = []
    for f in soup.find_all("form"):
        inputs = [inp.get("type", "text").lower() for inp in f.find_all("input")]
        names = [(inp.get("name") or "").lower() for inp in f.find_all("input")]
        has_password = "password" in inputs
        has_otp = any("otp" in n or "pin" in n for n in names)
        has_card = any("card" in n or "cvv" in n or "upi" in n for n in names)
        form_kind = "payment" if has_card else ("login" if has_password else ("registration" if inputs else "other"))
        forms.append({"kind": form_kind, "has_password": has_password, "has_otp": has_otp, "has_payment_fields": has_card})

    hidden_flags: List[Dict[str, str]] = []
    for comment in soup.find_all(string=lambda t: isinstance(t, Comment)):
        hits = detect_instruction_like_text(str(comment))
        for h in hits:
            hidden_flags.append({"location": "html_comment", "match": h})

    for tag in soup.find_all(style=True):
        if HIDDEN_STYLE_RE.search(tag.get("style", "")):
            txt = tag.get_text(" ", strip=True)
            for h in detect_instruction_like_text(txt):
                hidden_flags.append({"location": "hidden_css_element", "match": h})

    visible_text = soup.get_text(" ", strip=True)
    for h in detect_instruction_like_text(visible_text):
        hidden_flags.append({"location": "visible_text", "match": h})

    suspicious_claims = []
    for pat in SUSPICIOUS_CLAIM_PATTERNS:
        m = pat.search(visible_text)
        if m:
            suspicious_claims.append(m.group(0))

    return {
        "page_title": title,
        "extracted_text": visible_text[:20000],
        "detected_forms": forms,
        "suspicious_claims": suspicious_claims,
        "hidden_instruction_flags": hidden_flags,
    }
