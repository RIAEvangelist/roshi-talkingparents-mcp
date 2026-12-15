"""Roshi's TalkingParents MCP — 100% Local-First TalkingParents Archive, Search, BIFF Guard & SHA-256 PDF Studio.

Powered by TWiN's Bridge MV3 + authenticated TalkingParents REST sync (`tpapi.talkingparents.com`),
covering all 9 TalkingParents surfaces:
  - Secure Messaging (unalterable threads, read receipts, sentiment scores, attachments)
  - Accountable Calling (phone & video calls, voicemails, recordings, transcripts, local diarization handoff)
  - Shared Calendar (custody schedules, recurring events, cancellations)
  - Accountable Payments (strictly read-only financial ledger & payment requests)
  - Info Library (shared child/medical/school/emergency cards)
  - Personal Journal (private journal entries & attachments)
  - Vault Files (private & shared document storage)
  - Official Certified PDF Records (import & 16-digit authentication code verification)
  - Local SHA-256 Verified Court-Ready PDF Generator (honestly labeled local archive exports)
"""

from __future__ import annotations

__version__ = "0.1.0"
SERVICE_ID = "roshi-talkingparents-mcp"
SERVICE_NAME = "Roshi's TalkingParents MCP"
CANONICAL_HOSTNAME = "roshi.talkingparents.local"
CANONICAL_URL = f"https://{CANONICAL_HOSTNAME}"
DEFAULT_DASHBOARD_PORT = 8809
DEFAULT_MCP_HTTP_PORT = 8909

SUPPORTED_MODULES: tuple[str, ...] = (
    "messages",
    "attachments",
    "calling",
    "calendar",
    "payments",
    "info_library",
    "journal",
    "vault",
    "records",
)

MODULE_META: dict[str, dict[str, str]] = {
    "messages": {
        "label": "Messages",
        "web_url": "https://app.talkingparents.com/messages",
        "accent": "#38bdf8",
    },
    "attachments": {
        "label": "Attachments",
        "web_url": "https://app.talkingparents.com/attachments",
        "accent": "#d4a853",
    },
    "calling": {
        "label": "Accountable Calling",
        "web_url": "https://app.talkingparents.com/calling",
        "accent": "#34d399",
    },
    "calendar": {
        "label": "Shared Calendar",
        "web_url": "https://app.talkingparents.com/calendar",
        "accent": "#818cf8",
    },
    "payments": {
        "label": "Accountable Payments",
        "web_url": "https://app.talkingparents.com/payments",
        "accent": "#f59e0b",
    },
    "info_library": {
        "label": "Info Library",
        "web_url": "https://app.talkingparents.com/info-library",
        "accent": "#38bdf8",
    },
    "journal": {
        "label": "Personal Journal",
        "web_url": "https://app.talkingparents.com/journal",
        "accent": "#c084fc",
    },
    "vault": {
        "label": "Vault Files",
        "web_url": "https://app.talkingparents.com/vault",
        "accent": "#d4a853",
    },
    "records": {
        "label": "Certified Records",
        "web_url": "https://app.talkingparents.com/records",
        "accent": "#fb7185",
    },
}
