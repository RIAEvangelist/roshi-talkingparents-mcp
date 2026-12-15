"""Local BIFF (Brief, Informative, Friendly, Firm) & Court-Safety De-Escalation Guard.

TalkingParents messages are PERMANENTLY UNALTERABLE once sent and are routinely submitted
as exhibits in family court. This module evaluates any draft message locally (100% offline,
deterministic heuristics + optional local LLM rewrite via Roshi's Environment / Model Manager)
before any live send is permitted.
"""

from __future__ import annotations

import re
from typing import Any

_PROFANITY_PATTERNS: tuple[str, ...] = (
    r"\bf+u+c+k+\w*",
    r"\bs+h+i+t+\w*",
    r"\bb+i+t+c+h+\w*",
    r"\ba+s+s+h+o+l+e+\w*",
    r"\bd+a+m+n+\w*",
    r"\bh+e+l+l+\b",
    r"\bc+r+a+p+\b",
    r"\bidiot\w*",
    r"\bstupid\w*",
    r"\bpathetic\w*",
    r"\bcrazy\b",
    r"\binsane\b",
    r"\bnarcissist\w*",
    r"\bpsycho\w*",
    r"\bliar\w*",
    r"\blying\b",
    r"\bmanipulat\w*",
    r"\btoxic\b",
)

_ACCUSATORY_PATTERNS: tuple[tuple[str, str], ...] = (
    (r"\byou always\b", "Absolute blame phrasing ('you always') escalates conflict; state the specific date/fact instead."),
    (r"\byou never\b", "Absolute blame phrasing ('you never') escalates conflict; state the specific event or request."),
    (r"\byou refuse to\b", "Loaded phrasing ('you refuse to'); state what occurred neutrally."),
    (r"\byou don't care\b", "Motive attribution ('you don't care'); stick to observable logistics."),
    (r"\byou are the problem\b", "Personal attack phrasing; refocus strictly on the child's schedule or need."),
    (r"\byour fault\b", "Blame attribution ('your fault'); replace with neutral factual coordination."),
    (r"\bsee you in court\b", "Litigation threat inside co-parent messaging; let counsel handle legal notices."),
    (r"\bmy lawyer\b|\bmy attorney\b", "Mentioning counsel can inflame routine logistics; verify whether necessary."),
    (r"\bhow dare you\b", "Hostile rhetorical question; remove and state the concrete question/proposal."),
    (r"\bstop lying\b|\bquit lying\b", "Direct accusation of lying; cite the exact record/timestamp calmly instead."),
)

_POLITE_MARKERS: tuple[str, ...] = (
    "thank you",
    "thanks",
    "please",
    "appreciate",
    "hi ",
    "hello",
    "hope ",
    "let me know",
    "confirm",
)


def analyze_biff(
    message: str,
    *,
    subject: str = "",
    max_chars: int = 4000,
) -> dict[str, Any]:
    """Run deterministic local BIFF (Brief, Informative, Friendly, Firm) scoring on a draft.

    Returns:
      - `risk_level`: `"low"` | `"medium"` | `"high"`
      - `biff_score`: 0..100 (higher is calmer, more court-ready)
      - `axes`: per-axis scores (`brief`, `informative`, `friendly`, `firm`)
      - `flags`: structured list of `{code, severity, detail}`
      - `suggestions`: concrete actionable improvements
      - `unalterable_notice`: explicit reminder that TalkingParents messages cannot be edited/deleted
    """
    text = (message or "").strip()
    subj = (subject or "").strip()
    combined = f"{subj}\n{text}".strip()
    low = combined.lower()

    flags: list[dict[str, str]] = []
    suggestions: list[str] = []

    if not text:
        return {
            "risk_level": "high",
            "biff_score": 0,
            "axes": {"brief": 0, "informative": 0, "friendly": 0, "firm": 0},
            "flags": [{"code": "empty_message", "severity": "high", "detail": "Message body is empty."}],
            "suggestions": ["Write a concise, factual message focused on logistics or child needs."],
            "char_count": 0,
            "word_count": 0,
            "unalterable_notice": "TalkingParents messages are permanently unalterable once sent.",
        }

    words = re.findall(r"\b\w+\b", text)
    word_count = len(words)
    char_count = len(text)

    # 1. Profanity / name-calling check
    prof_hits: list[str] = []
    for pat in _PROFANITY_PATTERNS:
        if re.search(pat, low):
            prof_hits.append(pat.strip(r"\b"))
    if prof_hits:
        flags.append(
            {
                "code": "hostile_or_profane_language",
                "severity": "high",
                "detail": "Detected profanity, insults, or diagnostic/character labels that read poorly in court records.",
            }
        )
        suggestions.append("Remove all insults, profanity, and character labels; state only neutral observable facts.")

    # 2. Accusatory / absolute / escalation phrases
    for pat, msg in _ACCUSATORY_PATTERNS:
        if re.search(pat, low):
            flags.append({"code": "accusatory_phrasing", "severity": "medium", "detail": msg})

    # 3. ALL CAPS shouting detection (words >= 4 letters, excluding common acronyms)
    acronyms = {"UTC", "PST", "PDT", "CST", "CDT", "EST", "EDT", "ASAP", "RSVP", "ADHD", "IEP", "PCP", "DOB", "PDF", "USA", "AM", "PM", "BIFF", "FAQ"}
    caps_words = [w for w in re.findall(r"\b[A-Z]{4,}\b", combined) if w not in acronyms]
    if len(caps_words) >= 2:
        flags.append(
            {
                "code": "all_caps_emphasis",
                "severity": "medium",
                "detail": f"Detected {len(caps_words)} ALL-CAPS words, which read as shouting in printed transcripts.",
            }
        )
        suggestions.append("Replace ALL-CAPS words with standard sentence capitalization.")

    # 4. Excessive exclamation / question punctuation
    if re.search(r"[!?]{2,}", combined) or combined.count("!") >= 3:
        flags.append(
            {
                "code": "intense_punctuation",
                "severity": "low",
                "detail": "Repeated exclamation or question marks convey emotional heat.",
            }
        )
        suggestions.append("Use calm single periods or a single clear question mark.")

    # 5. Brevity check
    brief_score = 100
    if char_count > max_chars:
        brief_score = 20
        flags.append(
            {
                "code": "exceeds_max_length",
                "severity": "high",
                "detail": f"Message length ({char_count} chars) exceeds local policy max ({max_chars} chars).",
            }
        )
        suggestions.append(f"Trim the message under {max_chars} characters (ideally 1–2 short paragraphs).")
    elif word_count > 220:
        brief_score = 55
        flags.append(
            {
                "code": "long_message",
                "severity": "low",
                "detail": f"Message is {word_count} words. Shorter BIFF messages (under ~150 words) reduce conflict.",
            }
        )
        suggestions.append("Consider tightening to 1–2 short paragraphs covering only the essential logistics.")

    # 6. Friendly / civil tone check
    has_polite = any(m in low for m in _POLITE_MARKERS)
    friendly_score = 92 if has_polite else 76
    if prof_hits:
        friendly_score = max(10, friendly_score - 55)
    acc_count = sum(1 for f in flags if f["code"] == "accusatory_phrasing")
    friendly_score = max(15, friendly_score - acc_count * 18)
    if caps_words:
        friendly_score = max(20, friendly_score - 12)

    if not has_polite and word_count >= 12:
        suggestions.append("Consider adding a brief neutral opener or closer (e.g., 'Thanks for confirming.').")

    # 7. Informative & Firm check
    has_concrete_info = bool(
        re.search(r"\b(?:\d{1,2}:\d{2}|\d{1,2}/\d{1,2}|monday|tuesday|wednesday|thursday|friday|saturday|sunday|pickup|pick-up|drop-off|dropoff|appointment|school|doctor|confirm|please let me know|schedule|receipt|expense)\b", low)
    )
    informative_score = 92 if has_concrete_info else 78
    if prof_hits or acc_count >= 2:
        informative_score = max(15, informative_score - len(prof_hits) * 20 - acc_count * 12)
    firm_score = 88 if not prof_hits and acc_count == 0 else max(10, 88 - len(prof_hits) * 30 - acc_count * 15)

    overall = int(round((brief_score * 0.20) + (informative_score * 0.25) + (friendly_score * 0.35) + (firm_score * 0.20)))
    if prof_hits:
        overall = min(overall, 45)
    overall = max(0, min(100, overall))

    high_flags = [f for f in flags if f["severity"] == "high"]
    med_flags = [f for f in flags if f["severity"] == "medium"]
    if high_flags or overall < 55:
        risk_level = "high"
    elif med_flags or overall < 78:
        risk_level = "medium"
    else:
        risk_level = "low"

    if not suggestions:
        suggestions.append("Tone looks brief, informative, neutral, and court-ready.")

    return {
        "risk_level": risk_level,
        "biff_score": overall,
        "axes": {
            "brief": brief_score,
            "informative": informative_score,
            "friendly": friendly_score,
            "firm": firm_score,
        },
        "flags": flags,
        "suggestions": list(dict.fromkeys(suggestions)),
        "char_count": char_count,
        "word_count": word_count,
        "unalterable_notice": (
            "IMPORTANT: TalkingParents messages are permanently unalterable and court-admissible "
            "once sent. Review carefully before confirming."
        ),
    }
