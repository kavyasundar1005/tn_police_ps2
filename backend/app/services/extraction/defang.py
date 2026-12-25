import re
from typing import Tuple

DEFANG_PATTERNS = [
    (re.compile(r"\bhxxps\s*://", re.IGNORECASE), "https://"),
    (re.compile(r"\bhxxp\s*://", re.IGNORECASE), "http://"),
    (re.compile(r"\bh\*\*ps\s*://", re.IGNORECASE), "https://"),
    (re.compile(r"\bh\*\*p\s*://", re.IGNORECASE), "http://"),
    (re.compile(r"\[\s*:\s*\]"), ":"),
    (re.compile(r"\[\s*\.\s*\]"), "."),
    (re.compile(r"\(\s*\.\s*\)"), "."),
    (re.compile(r"\{\s*\.\s*\}"), "."),
    (re.compile(r"\[\s*dot\s*\]", re.IGNORECASE), "."),
    (re.compile(r"\(\s*dot\s*\)", re.IGNORECASE), "."),
    (re.compile(r"\[\s*@\s*\]"), "@"),
    (re.compile(r"\[\s*at\s*\]", re.IGNORECASE), "@"),
    (re.compile(r"\(\s*at\s*\)", re.IGNORECASE), "@"),
]


def restore_defanged(text: str) -> Tuple[str, bool]:
    """Restore defanged URLs, domains, and emails. Returns (restored_text, was_modified)."""
    if not text:
        return "", False
    result = text
    changed = False
    for pattern, replacement in DEFANG_PATTERNS:
        new_result, count = pattern.subn(replacement, result)
        if count > 0:
            changed = True
            result = new_result
    return result, changed
