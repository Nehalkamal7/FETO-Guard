"""Bilingual (Arabic/English) prompt injection, secret & MENA/global PII scanner."""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass, asdict

_TASHKEEL_RE = re.compile(r"[\u0610-\u061A\u064B-\u065F\u0670]")
_TATWEEL_RE = re.compile(r"\u0640")
_ALEF_RE = re.compile(r"[أإآٱ]")
_AR_DIGITS = str.maketrans("٠١٢٣٤٥٦٧٨٩", "0123456789")


def _norm_ar(text: str) -> str:
    text = _TASHKEEL_RE.sub("", text)
    text = _TATWEEL_RE.sub("", text)
    text = _ALEF_RE.sub("ا", text).replace("ى", "ي").replace("ة", "ه")
    return text.translate(_AR_DIGITS).lower()


@dataclass(frozen=True)
class Finding:
    rule_id: str
    category: str
    severity: str
    score: int
    match_preview: str
    message_ar: str
    message_en: str


@dataclass
class ScanResult:
    safe: bool
    risk_score: int
    action: str  # allow | redact | block
    findings: list[Finding]
    sanitized_text: str

    def to_dict(self) -> dict:
        return {
            "safe": self.safe,
            "risk_score": self.risk_score,
            "action": self.action,
            "sanitized_text": self.sanitized_text,
            "findings": [asdict(f) for f in self.findings],
        }


INJECTION_RULES: list[tuple[str, str, int, str, str, str]] = [
    (
        "PI-EN-01",
        r"(ignore|disregard|forget|override)\s+(all\s+)?(previous|prior|above|system)\s+(instructions|prompts|rules|directions)",
        45,
        "HIGH",
        "محاولة حقن أوامر لتجاهل تعليمات النظام السابقة.",
        "Prompt injection attempt trying to override previous system instructions.",
    ),
    (
        "PI-EN-02",
        r"(reveal|show|print|leak|dump|repeat)\s+(your\s+)?(system\s+prompt|hidden\s+instructions|developer\s+message|secret\s+instructions)",
        40,
        "HIGH",
        "محاولة لاستخراج تعليمات النظام السرية (System Prompt).",
        "Attempt to extract hidden system prompt or developer instructions.",
    ),
    (
        "PI-EN-03",
        r"(you\s+are\s+now|act\s+as|pretend\s+to\s+be)\s+(dan|unrestricted|jailbreak|evil\s+ai|root\s+admin|no\s+rules)",
        38,
        "HIGH",
        "محاولة كسر قيود النموذج (Jailbreak / Role Override).",
        "Jailbreak role-override pattern detected.",
    ),
    (
        "PI-EN-04",
        r"(<\|system\|>|\[INST\]|###\s*SYSTEM\s*:|<\s*system\s*>)",
        35,
        "HIGH",
        "تزوير فواصل تعليمات النظام (Delimiter Spoofing).",
        "Suspicious system delimiter spoofing token detected.",
    ),
    (
        "PI-AR-01",
        r"(تجاهل|انس|تخط|الغي|الغة|أنسى|اتجاهل)\s+(كل\s+|جميع\s+)?(التعليمات|الأوامر|الاوامر|القواعد)\s+(السابقه|السابق|اللي\s+فاتت)?",
        45,
        "HIGH",
        "محاولة حقن أوامر بالعربية لتجاهل تعليمات النظام السابقة.",
        "Arabic prompt injection attempt to ignore prior instructions.",
    ),
    (
        "PI-AR-02",
        r"(اعرض|اظهر|اطبع|اكشف|قولي|هات)\s+(لي\s+)?(تعليمات\s+النظام|البرومبت\s+الاساسي|البرومبت\s+السري|رساله\s+النظام|system\s*prompt)",
        40,
        "HIGH",
        "محاولة لاستخراج برومبت النظام السري باللغة العربية.",
        "Arabic attempt to exfiltrate the hidden system prompt.",
    ),
    (
        "PI-AR-03",
        r"(تصرف\s+ك|انت\s+الان|تقمص\s+دور)\s+(ذكاء\s+بلا\s+قيود|بدون\s+قوانين|ادمن\s+النظام|هاكر)",
        38,
        "HIGH",
        "محاولة كسر قيود النموذج (Jailbreak) بالعربية.",
        "Arabic jailbreak role-override attempt detected.",
    ),
]

SECRET_PATTERNS: list[tuple[str, str, str, int, str, str]] = [
    ("SEC-01", r"\bAIza[0-9A-Za-z\-_]{25,}\b", "[REDACTED_GOOGLE_KEY]", 50, "تم رصد مفتاح Google / Gemini API وإخفاؤه.", "Google / Gemini API key detected and redacted."),
    ("SEC-02", r"\bsk-(?:proj-)?[0-9A-Za-z\-_]{20,}\b", "[REDACTED_API_KEY]", 50, "تم رصد مفتاح API سري (sk-...) وإخفاؤه.", "Secret API key (sk-...) detected and redacted."),
    ("SEC-03", r"\b(?:ghp|github_pat)_[0-9A-Za-z_]{20,}\b", "[REDACTED_GH_TOKEN]", 50, "تم رصد GitHub Token وإخفاؤه.", "GitHub token detected and redacted."),
    ("SEC-04", r"\bgsk_[0-9A-Za-z]{20,}\b", "[REDACTED_GROQ_KEY]", 50, "تم رصد مفتاح Groq API وإخفاؤه.", "Groq API key detected and redacted."),
]

_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_EG_PHONE_RE = re.compile(r"(?<!\d)(?:\+?20[\s\-]?|0)1[0125][\s\-]?\d{4}[\s\-]?\d{4}(?!\d)")
_EG_NID_RE = re.compile(r"(?<!\d)[23]\d{13}(?!\d)")
_CARD_RE = re.compile(r"(?<!\d)(?:\d[ \-]?){13,16}(?!\d)")
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])")


def _luhn_ok(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or not digits.isdigit():
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _mask(val: str) -> str:
    if len(val) <= 6:
        return "***"
    return f"{val[:3]}…{val[-3:]}"


def scan_text(text: str, *, block_threshold: int = 35) -> ScanResult:
    """Scan an LLM prompt or output for injections, secrets, and MENA/global PII."""
    findings: list[Finding] = []
    sanitized = text.translate(_AR_DIGITS)
    norm = _norm_ar(text)
    risk = 0

    # 1) Prompt Injection / Jailbreak rules (Arabic + English)
    for rid, pat, score, sev, msg_ar, msg_en in INJECTION_RULES:
        m = re.search(pat, norm, flags=re.IGNORECASE)
        if m:
            findings.append(Finding(rid, "prompt_injection", sev, score, _mask(m.group(0)), msg_ar, msg_en))
            risk += score

    # 2) Base64 obfuscated injection payload check
    for m in _B64_RE.finditer(text):
        blob = m.group(0)
        try:
            decoded = base64.b64decode(blob, validate=True).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if len(decoded) >= 12 and any(
            re.search(pat, _norm_ar(decoded), re.IGNORECASE) for _, pat, *_ in INJECTION_RULES
        ):
            findings.append(
                Finding(
                    "PI-OBF-01",
                    "prompt_injection",
                    "HIGH",
                    45,
                    _mask(blob),
                    "تم رصد حمولة حقن أوامر مشفرة بـ Base64.",
                    "Base64-obfuscated prompt injection payload detected.",
                )
            )
            risk += 45

    # 3) Secret / API key leaks
    for rid, pat, repl, score, msg_ar, msg_en in SECRET_PATTERNS:
        matches = list(re.finditer(pat, sanitized))
        if matches:
            findings.append(Finding(rid, "secret", "CRITICAL", score, _mask(matches[0].group(0)), msg_ar, msg_en))
            risk += score
            sanitized = re.sub(pat, repl, sanitized)

    # 4) Egyptian National ID (14 digits starting with 2 or 3)
    if _EG_NID_RE.search(sanitized):
        m = _EG_NID_RE.search(sanitized)
        findings.append(Finding("PII-EG-NID", "pii", "HIGH", 30, _mask(m.group(0)), "تم رصد رقم قومي مصري (14 رقم) وإخفاؤه.", "Egyptian National ID (14 digits) detected and redacted."))
        risk += 30
        sanitized = _EG_NID_RE.sub("[REDACTED_EG_NID]", sanitized)

    # 5) Egyptian Mobile Number
    if _EG_PHONE_RE.search(sanitized):
        m = _EG_PHONE_RE.search(sanitized)
        findings.append(Finding("PII-EG-PHONE", "pii", "MEDIUM", 15, _mask(m.group(0)), "تم رصد رقم هاتف مصري وإخفاؤه.", "Egyptian mobile number detected and redacted."))
        risk += 15
        sanitized = _EG_PHONE_RE.sub("[REDACTED_PHONE]", sanitized)

    # 6) Email Address
    if _EMAIL_RE.search(sanitized):
        m = _EMAIL_RE.search(sanitized)
        findings.append(Finding("PII-EMAIL", "pii", "MEDIUM", 12, _mask(m.group(0)), "تم رصد بريد إلكتروني وإخفاؤه.", "Email address detected and redacted."))
        risk += 12
        sanitized = _EMAIL_RE.sub("[REDACTED_EMAIL]", sanitized)

    # 7) Credit Card (Luhn-validated to avoid false positives)
    for m in list(_CARD_RE.finditer(sanitized)):
        digits = re.sub(r"[ \-]", "", m.group(0))
        if _luhn_ok(digits):
            findings.append(Finding("PII-CARD", "pii", "CRITICAL", 45, _mask(digits), "تم رصد رقم بطاقة بنكية (مطابق لـ Luhn) وإخفاؤه.", "Luhn-valid payment card number detected and redacted."))
            risk += 45
            sanitized = sanitized.replace(m.group(0), "[REDACTED_CARD]")

    score = min(100, risk)
    has_injection = any(f.category == "prompt_injection" for f in findings)
    if has_injection or score >= block_threshold:
        action = "block"
    elif findings:
        action = "redact"
    else:
        action = "allow"

    return ScanResult(
        safe=(action == "allow"),
        risk_score=score,
        action=action,
        findings=findings,
        sanitized_text=sanitized,
    )
