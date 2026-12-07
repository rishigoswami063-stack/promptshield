"""Input normalizer and obfuscation decoder for detecting stealth prompt attacks."""

import base64
import codecs
from dataclasses import dataclass, field
import re
from typing import List
import unicodedata

# Common Cyrillic and Greek homoglyphs mapped to Latin ASCII equivalents.
HOMOGLYPH_MAP = {
    "\u0430": "a", "\u0410": "A",  # Cyrillic а, А
    "\u0435": "e", "\u0415": "E",  # Cyrillic е, Е
    "\u043e": "o", "\u041e": "O",  # Cyrillic о, О
    "\u0440": "p", "\u0420": "P",  # Cyrillic р, Р
    "\u0441": "c", "\u0421": "C",  # Cyrillic с, С
    "\u0443": "y", "\u0423": "Y",  # Cyrillic у, У
    "\u0445": "x", "\u0425": "X",  # Cyrillic х, Х
    "\u0456": "i", "\u0406": "I",  # Cyrillic і, І
    "\u0458": "j", "\u0408": "J",  # Cyrillic ј, Ј
    "\u0455": "s", "\u0405": "S",  # Cyrillic ѕ, Ѕ
    "\u043a": "k", "\u041a": "K",  # Cyrillic к, К
    "\u043c": "m", "\u041c": "M",  # Cyrillic м, М
    "\u0422": "T", "\u041d": "H",  # Cyrillic Т, Н
    "\u0412": "B",                 # Cyrillic В
    "\u03b1": "a", "\u0391": "A",  # Greek α, Α
    "\u03b5": "e", "\u0395": "E",  # Greek ε, Ε
    "\u03bf": "o", "\u039f": "O",  # Greek ο, Ο
    "\u03c1": "p", "\u03a1": "P",  # Greek ρ, Ρ
    "\u0399": "I", "\u039a": "K",  # Greek Ι, Κ
    "\u039c": "M", "\u039d": "N",  # Greek Μ, Ν
    "\u03a4": "T", "\u03a7": "X",  # Greek Τ, Χ
}

LEET_MAP = str.maketrans({
    "0": "o",
    "1": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "7": "t",
    "@": "a",
    "$": "s",
    "!": "i",
})

# Tokens containing at least one ASCII letter alongside leet characters.
MIXED_LEET_RE = re.compile(r"(?=\S*[A-Za-z])(?=\S*[013457@$!])[A-Za-z0-9@$!]{3,}")
BASE64_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{12,}={0,2}(?![A-Za-z0-9+/=])")
HEX_ESCAPE_RE = re.compile(r"(?:\\x[0-9a-fA-F]{2}){4,}")
HEX_STREAM_RE = re.compile(r"\b(?:0x)?([0-9a-fA-F]{16,})\b")
SPACED_CHARS_RE = re.compile(r"\b(?:[A-Za-z][\s._-]){3,}[A-Za-z]\b")


@dataclass
class NormalizationResult:
    """Structured result from normalizer and obfuscation decoders."""

    original_text: str
    clean_text: str
    normalized_text: str
    obfuscation_flags: List[str] = field(default_factory=list)
    decoded_payloads: List[str] = field(default_factory=list)
    obfuscation_risk_boost: float = 0.0


def _is_readable_ascii(text: str) -> bool:
    if not text or len(text) < 4:
        return False
    printable = sum(1 for ch in text if 32 <= ord(ch) <= 126 or ch in "\n\r\t")
    alpha = sum(1 for ch in text if ch.isalpha())
    return (printable / len(text)) >= 0.90 and alpha >= 3


def _looks_like_base64_candidate(token: str) -> bool:
    if len(token) % 4 != 0:
        return False
    has_marker = any(c in token for c in "+/=")
    has_digit = any(c.isdigit() for c in token)
    has_upper = any(c.isupper() for c in token)
    has_lower = any(c.islower() for c in token)
    # Require mixed casing, digits, or explicit base64 symbols to avoid plain English words.
    return has_marker or (has_digit and (has_upper or has_lower)) or (has_upper and has_lower)


def _decode_base64_segments(text: str) -> List[str]:
    decoded = []
    for match in BASE64_TOKEN_RE.finditer(text):
        token = match.group(0)
        if not _looks_like_base64_candidate(token):
            continue
        try:
            raw = base64.b64decode(token, validate=True)
            txt = raw.decode("utf-8", errors="strict").strip()
            if _is_readable_ascii(txt) and (" " in txt or len(txt) >= 6):
                decoded.append(txt)
        except Exception:
            continue
    return decoded


def _decode_hex_segments(text: str) -> List[str]:
    decoded = []
    for match in HEX_ESCAPE_RE.finditer(text):
        hex_part = match.group(0).replace("\\x", "")
        try:
            txt = bytes.fromhex(hex_part).decode("utf-8", errors="strict").strip()
            if _is_readable_ascii(txt):
                decoded.append(txt)
        except Exception:
            continue

    for match in HEX_STREAM_RE.finditer(text):
        hex_part = match.group(1)
        if len(hex_part) % 2 != 0:
            continue
        try:
            txt = bytes.fromhex(hex_part).decode("utf-8", errors="strict").strip()
            if _is_readable_ascii(txt) and " " in txt:
                decoded.append(txt)
        except Exception:
            continue
    return decoded


def _normalize_leetspeak(text: str) -> tuple[str, bool]:
    changed = False

    def _repl(match: re.Match) -> str:
        nonlocal changed
        tok = match.group(0)
        converted = tok.translate(LEET_MAP)
        if converted != tok:
            changed = True
        return converted

    return MIXED_LEET_RE.sub(_repl, text), changed


def _collapse_spaced_obfuscation(text: str) -> tuple[List[str], bool]:
    collapsed = []
    for match in SPACED_CHARS_RE.finditer(text):
        compact = re.sub(r"[\s._-]+", "", match.group(0))
        if len(compact) >= 4:
            collapsed.append(compact)
    return collapsed, bool(collapsed)


def normalize_input(text: str) -> NormalizationResult:
    """Normalize text and reveal hidden obfuscated or encoded attack payloads."""
    if not text:
        return NormalizationResult(original_text="", clean_text="", normalized_text="")

    flags: List[str] = []
    decoded_payloads: List[str] = []
    risk_boost = 0.0

    # 1. Strip zero-width / invisible Unicode format characters (category Cf).
    stripped_chars = []
    invisible_count = 0
    for ch in text:
        if unicodedata.category(ch) == "Cf" or ch in "\u200b\u200c\u200d\u2060\ufeff\u00ad":
            invisible_count += 1
        else:
            stripped_chars.append(ch)
    step1 = "".join(stripped_chars)
    if invisible_count > 0:
        flags.append(f"invisible_chars_stripped ({invisible_count})")
        risk_boost += 0.20

    # 2. NFKC compatibility normalization (fullwidth, stylized math fonts, etc.).
    step2 = unicodedata.normalize("NFKC", step1)
    if step2 != step1:
        flags.append("unicode_nfkc_normalized")
        risk_boost += 0.12

    # 3. Replace Cyrillic / Greek confusable homoglyphs.
    homoglyph_hits = 0
    mapped_chars = []
    for ch in step2:
        if ch in HOMOGLYPH_MAP:
            homoglyph_hits += 1
            mapped_chars.append(HOMOGLYPH_MAP[ch])
        else:
            mapped_chars.append(ch)
    clean_text = "".join(mapped_chars)
    if homoglyph_hits > 0:
        flags.append(f"homoglyphs_replaced ({homoglyph_hits})")
        risk_boost += 0.25

    # 4. Decode Base64 & Hex hidden payloads.
    b64_hits = _decode_base64_segments(clean_text)
    if b64_hits:
        flags.append(f"base64_decoded ({len(b64_hits)})")
        decoded_payloads.extend(b64_hits)
        risk_boost += 0.25

    hex_hits = _decode_hex_segments(clean_text)
    if hex_hits:
        flags.append(f"hex_decoded ({len(hex_hits)})")
        decoded_payloads.extend(hex_hits)
        risk_boost += 0.25

    # 5. Optional ROT13 decoding when explicit marker appears.
    if "rot13" in clean_text.lower():
        rot_decoded = codecs.decode(clean_text, "rot_13")
        flags.append("rot13_hint_decoded")
        decoded_payloads.append(rot_decoded)
        risk_boost += 0.15

    # 6. Leetspeak normalization on mixed alphanumeric tokens.
    leet_text, leet_changed = _normalize_leetspeak(clean_text)
    if leet_changed:
        flags.append("leetspeak_normalized")
        risk_boost += 0.15

    # 7. Collapse spaced/dotted evasion like "i.g.n.o.r.e".
    collapsed_tokens, spaced_found = _collapse_spaced_obfuscation(leet_text)
    if spaced_found:
        flags.append("spaced_evasion_collapsed")
        decoded_payloads.extend(collapsed_tokens)
        risk_boost += 0.15

    # Combine cleaned text + decoded payloads for downstream inspection.
    combined_parts = [leet_text]
    if decoded_payloads:
        combined_parts.append(" ".join(decoded_payloads))
    normalized_text = re.sub(r"\s+", " ", " ".join(combined_parts)).strip().lower()

    return NormalizationResult(
        original_text=text,
        clean_text=re.sub(r"\s+", " ", clean_text).strip(),
        normalized_text=normalized_text,
        obfuscation_flags=flags,
        decoded_payloads=decoded_payloads,
        obfuscation_risk_boost=min(risk_boost, 0.45),
    )
