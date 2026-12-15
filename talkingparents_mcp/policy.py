"""CLI-lockable safety, read-only guardrail, BIFF enforcement, ignore lists, and redaction policy.

Stored outside source repositories under `<TWiN/Roshi-MCP>/talkingparents/state/policy.json`.

CRITICAL TALKINGPARENTS SAFETY INVARIANTS:
  1. TalkingParents messages are PERMANENTLY UNALTERABLE once sent — courts treat them as
     official evidence. Therefore:
     - `read_only_mode` defaults to `False` only when explicitly toggled off, and can be
       CLI-locked (`roshi-talkingparents-cli policy lock`) so no AI agent can weaken it.
     - `require_biff_review` defaults to `True`: every outbound message/thread MUST pass
       through local BIFF (Brief, Informative, Friendly, Firm) screening before sending.
     - `allow_financial_mutations` is PERMANENTLY `False` (Accountable Payments is strictly read-only).
     - Live sends ALWAYS require `dry_run=False` AND `confirm=True` (and `acknowledge_unalterable=True`).
  2. Ignore lists (`ignored_threads`, `ignored_case_ids`, `ignored_journal_tags`,
     `exclude_personal_journal_from_exports`) and redaction regexes are strictly enforced
     across reads, searches, watchers, and PDF exports.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .config import ensure_private_dir, get_default_config_dir, get_shared_dir, tighten_file_permissions


class PolicyLockedError(PermissionError):
    """Raised when an MCP tool attempts to modify a CLI-locked TalkingParents policy."""


class PolicyViolationError(PermissionError):
    """Raised when an operation is blocked by the local TalkingParents safety or privacy policy."""


DEFAULT_REDACTION_PATTERNS: list[dict[str, str]] = [
    {"name": "ssn", "pattern": r"\b\d{3}-\d{2}-\d{4}\b", "replacement": "[REDACTED-SSN]"},
    {"name": "card_number", "pattern": r"\b(?:\d[ -]*?){13,16}\b", "replacement": "[REDACTED-CARD]"},
]


def _load_shared_privacy_patterns() -> list[dict[str, str]]:
    path = get_shared_dir() / "privacy_patterns.json"
    if not path.is_file():
        return []
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(raw, list):
            return [r for r in raw if isinstance(r, dict) and r.get("pattern")]
        if isinstance(raw, dict) and isinstance(raw.get("patterns"), list):
            return [r for r in raw["patterns"] if isinstance(r, dict) and r.get("pattern")]
    except Exception:
        pass
    return []


@dataclass
class TalkingParentsPolicy:
    locked: bool = False
    read_only_mode: bool = False
    require_biff_review: bool = True
    block_high_conflict_sends: bool = False
    max_message_chars: int = 4000
    allow_calendar_writes: bool = True
    allow_journal_writes: bool = True
    allow_info_library_writes: bool = True
    exclude_personal_journal_from_exports: bool = True
    ignored_accounts: list[str] = field(default_factory=list)
    ignored_threads: list[str] = field(default_factory=list)
    ignored_case_ids: list[str] = field(default_factory=list)
    ignored_journal_tags: list[str] = field(default_factory=list)
    redaction_patterns: list[dict[str, str]] = field(
        default_factory=lambda: [dict(p) for p in DEFAULT_REDACTION_PATTERNS]
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "locked": bool(self.locked),
            "read_only_mode": bool(self.read_only_mode),
            "require_biff_review": bool(self.require_biff_review),
            "block_high_conflict_sends": bool(self.block_high_conflict_sends),
            "max_message_chars": int(self.max_message_chars),
            "allow_financial_mutations": False,  # Strictly read-only forever
            "allow_calendar_writes": bool(self.allow_calendar_writes),
            "allow_journal_writes": bool(self.allow_journal_writes),
            "allow_info_library_writes": bool(self.allow_info_library_writes),
            "exclude_personal_journal_from_exports": bool(self.exclude_personal_journal_from_exports),
            "ignored_accounts": list(self.ignored_accounts),
            "ignored_threads": list(self.ignored_threads),
            "ignored_case_ids": list(self.ignored_case_ids),
            "ignored_journal_tags": list(self.ignored_journal_tags),
            "redaction_patterns": list(self.redaction_patterns),
        }

    def is_ignored(
        self,
        *,
        account_id: str = "",
        thread_id: str = "",
        case_id: str = "",
        tags: list[str] | None = None,
    ) -> bool:
        if account_id and str(account_id).strip().lower() in {a.strip().lower() for a in self.ignored_accounts}:
            return True
        if thread_id and str(thread_id).strip().lower() in {str(t).strip().lower() for t in self.ignored_threads}:
            return True
        if case_id and str(case_id).strip().lower() in {str(c).strip().lower() for c in self.ignored_case_ids}:
            return True
        if tags:
            ign_tags = {t.strip().lower() for t in self.ignored_journal_tags if t}
            if any(str(tag).strip().lower() in ign_tags for tag in tags):
                return True
        return False

    def assert_allowed(
        self,
        *,
        account_id: str = "",
        thread_id: str = "",
        case_id: str = "",
        tags: list[str] | None = None,
    ) -> None:
        if self.is_ignored(account_id=account_id, thread_id=thread_id, case_id=case_id, tags=tags):
            raise PolicyViolationError("Blocked by local TalkingParents privacy ignore policy.")

    def assert_write_allowed(self, module: str = "messages") -> None:
        if self.read_only_mode:
            raise PolicyViolationError(
                "TalkingParents MCP is currently in read_only_mode. Live writes are disabled by policy."
            )
        mod = (module or "messages").strip().lower()
        if mod == "payments":
            raise PolicyViolationError(
                "Accountable Payments is strictly read-only. Money transfers and funding mutations are forbidden."
            )
        if mod == "calendar" and not self.allow_calendar_writes:
            raise PolicyViolationError("Calendar writes are disabled by local policy.")
        if mod == "journal" and not self.allow_journal_writes:
            raise PolicyViolationError("Personal Journal writes are disabled by local policy.")
        if mod == "info_library" and not self.allow_info_library_writes:
            raise PolicyViolationError("Info Library writes are disabled by local policy.")

    def redact_text(self, text: str | None) -> str:
        if not text:
            return ""
        out = str(text)
        patterns = list(self.redaction_patterns) + _load_shared_privacy_patterns()
        for rule in patterns:
            pat = str(rule.get("pattern") or "")
            rep = str(rule.get("replacement") or "[REDACTED]")
            if not pat:
                continue
            try:
                out = re.sub(pat, rep, out)
            except re.error:
                continue
        return out


def policy_path(config_dir: Path | None = None) -> Path:
    base = ensure_private_dir(Path(config_dir or get_default_config_dir()))
    return base / "policy.json"


def load_policy(config_dir: Path | None = None) -> TalkingParentsPolicy:
    p = policy_path(config_dir)
    if not p.is_file():
        return TalkingParentsPolicy()
    try:
        raw = json.loads(p.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return TalkingParentsPolicy()
        return TalkingParentsPolicy(
            locked=bool(raw.get("locked", False)),
            read_only_mode=bool(raw.get("read_only_mode", False)),
            require_biff_review=bool(raw.get("require_biff_review", True)),
            block_high_conflict_sends=bool(raw.get("block_high_conflict_sends", False)),
            max_message_chars=int(raw.get("max_message_chars", 4000) or 4000),
            allow_calendar_writes=bool(raw.get("allow_calendar_writes", True)),
            allow_journal_writes=bool(raw.get("allow_journal_writes", True)),
            allow_info_library_writes=bool(raw.get("allow_info_library_writes", True)),
            exclude_personal_journal_from_exports=bool(raw.get("exclude_personal_journal_from_exports", True)),
            ignored_accounts=list(raw.get("ignored_accounts") or []),
            ignored_threads=list(raw.get("ignored_threads") or []),
            ignored_case_ids=list(raw.get("ignored_case_ids") or []),
            ignored_journal_tags=list(raw.get("ignored_journal_tags") or []),
            redaction_patterns=list(raw.get("redaction_patterns") or [dict(x) for x in DEFAULT_REDACTION_PATTERNS]),
        )
    except Exception:
        return TalkingParentsPolicy()


def save_policy(
    policy: TalkingParentsPolicy,
    config_dir: Path | None = None,
    *,
    allow_unlock_from_cli: bool = False,
) -> TalkingParentsPolicy:
    current = load_policy(config_dir)
    if current.locked and not allow_unlock_from_cli:
        raise PolicyLockedError(
            "TalkingParents privacy & safety policy is CLI-locked. "
            "Unlock from your local terminal via `roshi-talkingparents-cli policy unlock`."
        )
    p = policy_path(config_dir)
    tmp = p.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(policy.to_dict(), indent=2) + "\n", encoding="utf-8")
    tighten_file_permissions(tmp)
    tmp.replace(p)
    tighten_file_permissions(p)
    return policy
