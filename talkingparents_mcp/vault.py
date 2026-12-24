"""100% Local SHA-256 Chain-of-Custody SQLite + FTS5 Vault for Roshi's TalkingParents MCP.

Covers all 9 TalkingParents modules non-destructively:
  1. Accounts & profiles (`accounts`)
  2. Secure Messaging (`threads`, `messages` with sent/viewed read receipts & sentiment)
  3. Attachments (`attachments` with local file path & SHA-256 digest)
  4. Accountable Calling (`calls` — voice/video calls, voicemails, recordings, transcripts)
  5. Shared Calendar (`calendar_events` — single/recurring schedules, cancellations)
  6. Accountable Payments (`payments` — strictly read-only financial activity & requests)
  7. Info Library (`info_library` — shared child/medical/school/emergency cards)
  8. Personal Journal (`journal_entries` — private timestamped notes & attachments)
  9. Vault Files (`vault_files`) & Official/Local Records (`records`)
  + Local BIFF Drafts (`drafts`), Watch Rules (`watch_rules`), and Sync Runs (`sync_runs`).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Any

from .config import ensure_private_dir, get_default_config_dir, get_default_exports_dir, get_default_vault_dir
from .policy import TalkingParentsPolicy, load_policy


def utc_now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with Path(path).open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def sha256_record(obj: dict[str, Any]) -> str:
    canonical = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


SCHEMA_SQL = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS accounts (
    account_id TEXT PRIMARY KEY,
    label TEXT NOT NULL DEFAULT '',
    user_id TEXT DEFAULT '',
    email TEXT DEFAULT '',
    display_name TEXT DEFAULT '',
    coparent_name TEXT DEFAULT '',
    case_id TEXT DEFAULT '',
    timezone TEXT DEFAULT '',
    plan_name TEXT DEFAULT '',
    browser TEXT DEFAULT 'chrome',
    profile_directory TEXT DEFAULT '',
    is_default INTEGER NOT NULL DEFAULT 0,
    last_sync_at TEXT DEFAULT '',
    raw_json TEXT DEFAULT '{}',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS threads (
    thread_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL DEFAULT 'default',
    case_id TEXT DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    created_by TEXT DEFAULT '',
    owner_user_id TEXT DEFAULT '',
    create_date_utc TEXT DEFAULT '',
    last_reply_date_utc TEXT DEFAULT '',
    last_reply_name TEXT DEFAULT '',
    last_reply_preview TEXT DEFAULT '',
    has_call INTEGER NOT NULL DEFAULT 0,
    is_new INTEGER NOT NULL DEFAULT 0,
    message_count INTEGER NOT NULL DEFAULT 0,
    timezone TEXT DEFAULT '',
    source TEXT NOT NULL DEFAULT 'live_api',
    content_sha256 TEXT NOT NULL DEFAULT '',
    raw_json TEXT DEFAULT '{}',
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS messages (
    message_id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL,
    account_id TEXT NOT NULL DEFAULT 'default',
    case_id TEXT DEFAULT '',
    item_type TEXT DEFAULT 'Message',
    sender_user_id TEXT DEFAULT '',
    sender_name TEXT DEFAULT '',
    sender_initials TEXT DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    sent_at_utc TEXT DEFAULT '',
    sent_at_local TEXT DEFAULT '',
    viewed_at_utc TEXT DEFAULT '',
    sentiment_score TEXT DEFAULT '',
    attachment_count INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT 'live_api',
    content_sha256 TEXT NOT NULL DEFAULT '',
    raw_json TEXT DEFAULT '{}',
    ingested_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_thread ON messages(thread_id, sent_at_utc);
CREATE INDEX IF NOT EXISTS idx_messages_sent ON messages(sent_at_utc);

CREATE TABLE IF NOT EXISTS attachments (
    attachment_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL DEFAULT 'default',
    thread_id TEXT DEFAULT '',
    message_id TEXT DEFAULT '',
    journal_id TEXT DEFAULT '',
    file_name TEXT NOT NULL DEFAULT '',
    file_extension TEXT DEFAULT '',
    mime_type TEXT DEFAULT '',
    file_size INTEGER NOT NULL DEFAULT 0,
    blob_name TEXT DEFAULT '',
    upload_date_utc TEXT DEFAULT '',
    local_path TEXT DEFAULT '',
    file_sha256 TEXT DEFAULT '',
    source TEXT NOT NULL DEFAULT 'live_api',
    raw_json TEXT DEFAULT '{}',
    ingested_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_attachments_thread ON attachments(thread_id);

CREATE TABLE IF NOT EXISTS calls (
    call_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL DEFAULT 'default',
    case_id TEXT DEFAULT '',
    thread_id TEXT DEFAULT '',
    call_type TEXT NOT NULL DEFAULT 'audio',
    direction TEXT DEFAULT '',
    caller_name TEXT DEFAULT '',
    callee_name TEXT DEFAULT '',
    started_at_utc TEXT DEFAULT '',
    ended_at_utc TEXT DEFAULT '',
    duration_seconds INTEGER NOT NULL DEFAULT 0,
    status TEXT DEFAULT '',
    has_recording INTEGER NOT NULL DEFAULT 0,
    recording_local_path TEXT DEFAULT '',
    recording_sha256 TEXT DEFAULT '',
    transcript_text TEXT DEFAULT '',
    transcript_source TEXT DEFAULT '',
    diarized_transcript_path TEXT DEFAULT '',
    source TEXT NOT NULL DEFAULT 'live_api',
    content_sha256 TEXT NOT NULL DEFAULT '',
    raw_json TEXT DEFAULT '{}',
    ingested_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_calls_started ON calls(started_at_utc);

CREATE TABLE IF NOT EXISTS calendar_events (
    event_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL DEFAULT 'default',
    case_id TEXT DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    description TEXT DEFAULT '',
    location TEXT DEFAULT '',
    category TEXT DEFAULT '',
    color TEXT DEFAULT '',
    start_at_utc TEXT DEFAULT '',
    end_at_utc TEXT DEFAULT '',
    all_day INTEGER NOT NULL DEFAULT 0,
    is_recurring INTEGER NOT NULL DEFAULT 0,
    recurrence_rule TEXT DEFAULT '',
    created_by TEXT DEFAULT '',
    status TEXT NOT NULL DEFAULT 'active',
    source TEXT NOT NULL DEFAULT 'live_api',
    content_sha256 TEXT NOT NULL DEFAULT '',
    raw_json TEXT DEFAULT '{}',
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_calendar_start ON calendar_events(start_at_utc);

CREATE TABLE IF NOT EXISTS payments (
    payment_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL DEFAULT 'default',
    case_id TEXT DEFAULT '',
    activity_type TEXT DEFAULT '',
    status TEXT DEFAULT '',
    amount_cents INTEGER NOT NULL DEFAULT 0,
    currency TEXT NOT NULL DEFAULT 'USD',
    direction TEXT DEFAULT '',
    payer_name TEXT DEFAULT '',
    payee_name TEXT DEFAULT '',
    category TEXT DEFAULT '',
    memo TEXT DEFAULT '',
    created_at_utc TEXT DEFAULT '',
    completed_at_utc TEXT DEFAULT '',
    due_date_utc TEXT DEFAULT '',
    source TEXT NOT NULL DEFAULT 'live_api',
    content_sha256 TEXT NOT NULL DEFAULT '',
    raw_json TEXT DEFAULT '{}',
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_payments_created ON payments(created_at_utc);

CREATE TABLE IF NOT EXISTS info_library (
    card_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL DEFAULT 'default',
    tab_name TEXT DEFAULT '',
    section_name TEXT DEFAULT '',
    title TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    updated_by TEXT DEFAULT '',
    updated_at_utc TEXT DEFAULT '',
    source TEXT NOT NULL DEFAULT 'live_api',
    content_sha256 TEXT NOT NULL DEFAULT '',
    raw_json TEXT DEFAULT '{}',
    ingested_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS journal_entries (
    journal_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL DEFAULT 'default',
    title TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    entry_date_utc TEXT DEFAULT '',
    tags_json TEXT DEFAULT '[]',
    attachment_count INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT 'live_api',
    content_sha256 TEXT NOT NULL DEFAULT '',
    raw_json TEXT DEFAULT '{}',
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_journal_date ON journal_entries(entry_date_utc);

CREATE TABLE IF NOT EXISTS vault_files (
    vault_item_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL DEFAULT 'default',
    parent_folder_id TEXT DEFAULT '',
    name TEXT NOT NULL DEFAULT '',
    description TEXT DEFAULT '',
    is_folder INTEGER NOT NULL DEFAULT 0,
    mime_type TEXT DEFAULT '',
    file_size INTEGER NOT NULL DEFAULT 0,
    blob_name TEXT DEFAULT '',
    is_shared INTEGER NOT NULL DEFAULT 0,
    is_starred INTEGER NOT NULL DEFAULT 0,
    created_at_utc TEXT DEFAULT '',
    local_path TEXT DEFAULT '',
    file_sha256 TEXT DEFAULT '',
    source TEXT NOT NULL DEFAULT 'live_api',
    raw_json TEXT DEFAULT '{}',
    ingested_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS records (
    record_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL DEFAULT 'default',
    record_kind TEXT NOT NULL DEFAULT 'official_certified_pdf',
    title TEXT NOT NULL DEFAULT '',
    auth_code_16 TEXT DEFAULT '',
    date_start_utc TEXT DEFAULT '',
    date_end_utc TEXT DEFAULT '',
    page_count INTEGER NOT NULL DEFAULT 0,
    local_path TEXT DEFAULT '',
    file_sha256 TEXT DEFAULT '',
    manifest_path TEXT DEFAULT '',
    extracted_text_preview TEXT DEFAULT '',
    is_official_tp_record INTEGER NOT NULL DEFAULT 0,
    created_at_utc TEXT NOT NULL,
    raw_json TEXT DEFAULT '{}'
);

CREATE TABLE IF NOT EXISTS drafts (
    draft_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL DEFAULT 'default',
    thread_id TEXT DEFAULT '',
    subject TEXT DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    attachments_json TEXT DEFAULT '[]',
    biff_score INTEGER NOT NULL DEFAULT 0,
    biff_risk TEXT DEFAULT 'unknown',
    biff_json TEXT DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'draft',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS watch_rules (
    rule_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    module TEXT NOT NULL DEFAULT 'messages',
    keyword TEXT DEFAULT '',
    sender_filter TEXT DEFAULT '',
    thread_filter TEXT DEFAULT '',
    notify_speech INTEGER NOT NULL DEFAULT 1,
    notify_agent_board INTEGER NOT NULL DEFAULT 1,
    board_channel TEXT DEFAULT '#announcements',
    cadence_json TEXT DEFAULT '{}',
    auto_star_json TEXT DEFAULT '{}',
    hot_thread INTEGER NOT NULL DEFAULT 0,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_triggered_at TEXT DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sync_runs (
    run_id TEXT PRIMARY KEY,
    account_id TEXT NOT NULL DEFAULT 'default',
    modules_json TEXT NOT NULL DEFAULT '[]',
    status TEXT NOT NULL DEFAULT 'completed',
    counts_json TEXT NOT NULL DEFAULT '{}',
    error_text TEXT DEFAULT '',
    started_at TEXT NOT NULL,
    finished_at TEXT DEFAULT ''
);

CREATE VIRTUAL TABLE IF NOT EXISTS vault_fts USING fts5(
    entity_type,
    entity_id,
    thread_id,
    title,
    author,
    body,
    timestamp_utc,
    tokenize='porter unicode61'
);
"""


class TalkingParentsVault:
    """Thread-safe SQLite + FTS5 local vault with SHA-256 chain-of-custody."""

    def __init__(
        self,
        *,
        vault_dir: Path | None = None,
        config_dir: Path | None = None,
        exports_dir: Path | None = None,
    ) -> None:
        self.vault_dir = ensure_private_dir(Path(vault_dir or get_default_vault_dir()))
        self.config_dir = ensure_private_dir(Path(config_dir or get_default_config_dir()))
        self.exports_dir = ensure_private_dir(Path(exports_dir or get_default_exports_dir()))
        self.blobs_dir = ensure_private_dir(self.vault_dir / "files")
        self.db_path = self.vault_dir / "talkingparents_vault.db"
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path), timeout=30.0)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.executescript(SCHEMA_SQL)
            existing_cols = {
                str(r["name"]) for r in conn.execute("PRAGMA table_info(watch_rules)").fetchall()
            }
            for col_name, col_def in (
                ("thread_filter", "TEXT DEFAULT ''"),
                ("cadence_json", "TEXT DEFAULT '{}'"),
                ("auto_star_json", "TEXT DEFAULT '{}'"),
                ("hot_thread", "INTEGER NOT NULL DEFAULT 0"),
            ):
                if col_name not in existing_cols:
                    conn.execute(f"ALTER TABLE watch_rules ADD COLUMN {col_name} {col_def}")

    def _policy(self) -> TalkingParentsPolicy:
        return load_policy(self.config_dir)

    def _upsert_fts(
        self,
        conn: sqlite3.Connection,
        *,
        entity_type: str,
        entity_id: str,
        thread_id: str = "",
        title: str = "",
        author: str = "",
        body: str = "",
        timestamp_utc: str = "",
    ) -> None:
        conn.execute(
            "DELETE FROM vault_fts WHERE entity_type = ? AND entity_id = ?",
            (entity_type, entity_id),
        )
        conn.execute(
            "INSERT INTO vault_fts(entity_type, entity_id, thread_id, title, author, body, timestamp_utc) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (entity_type, entity_id, thread_id, title, author, body, timestamp_utc),
        )

    def store_blob(self, data: bytes, *, category: str, filename: str) -> dict[str, Any]:
        """Store raw binary (attachment, audio recording, PDF) with deterministic SHA-256."""
        digest = sha256_bytes(data)
        safe_cat = "".join(ch for ch in (category or "misc") if ch.isalnum() or ch in ("-", "_")) or "misc"
        safe_name = Path(filename or "file.bin").name
        safe_name = "".join(ch if ch.isalnum() or ch in (".", "-", "_", " ") else "_" for ch in safe_name).strip() or "file.bin"
        dest_dir = ensure_private_dir(self.blobs_dir / safe_cat)
        dest = dest_dir / f"{digest[:12]}_{safe_name}"
        if not dest.exists():
            dest.write_bytes(data)
        return {
            "local_path": str(dest),
            "file_sha256": digest,
            "file_size": len(data),
        }

    # --- Accounts ---
    def upsert_account(self, data: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        aid = str(data.get("account_id") or data.get("user_id") or "default").strip()
        with self._connect() as conn:
            if data.get("is_default"):
                conn.execute("UPDATE accounts SET is_default = 0")
            existing = conn.execute("SELECT created_at FROM accounts WHERE account_id = ?", (aid,)).fetchone()
            created_at = existing["created_at"] if existing else now
            conn.execute(
                """
                INSERT OR REPLACE INTO accounts (
                    account_id, label, user_id, email, display_name, coparent_name, case_id,
                    timezone, plan_name, browser, profile_directory, is_default, last_sync_at,
                    raw_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    aid,
                    str(data.get("label") or data.get("display_name") or aid),
                    str(data.get("user_id") or ""),
                    str(data.get("email") or ""),
                    str(data.get("display_name") or ""),
                    str(data.get("coparent_name") or ""),
                    str(data.get("case_id") or ""),
                    str(data.get("timezone") or ""),
                    str(data.get("plan_name") or ""),
                    str(data.get("browser") or "chrome"),
                    str(data.get("profile_directory") or ""),
                    1 if data.get("is_default") else 0,
                    str(data.get("last_sync_at") or ""),
                    json.dumps(data.get("raw") or {}, ensure_ascii=False),
                    created_at,
                    now,
                ),
            )
        return self.get_account(aid) or {"account_id": aid}

    def get_account(self, account_id: str = "") -> dict[str, Any] | None:
        with self._connect() as conn:
            if account_id:
                row = conn.execute("SELECT * FROM accounts WHERE account_id = ?", (account_id,)).fetchone()
            else:
                row = conn.execute("SELECT * FROM accounts ORDER BY is_default DESC, updated_at DESC LIMIT 1").fetchone()
            return dict(row) if row else None

    def list_accounts(self) -> list[dict[str, Any]]:
        pol = self._policy()
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM accounts ORDER BY is_default DESC, updated_at DESC").fetchall()
            out = []
            for r in rows:
                d = dict(r)
                if pol.is_ignored(account_id=d["account_id"], case_id=d.get("case_id", "")):
                    continue
                d.pop("raw_json", None)
                out.append(d)
            return out

    # --- Threads & Messages ---
    def upsert_thread(self, item: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        tid = str(item.get("thread_id") or item.get("threadID") or "").strip()
        if not tid:
            raise ValueError("thread_id is required")
        rec_hash = sha256_record(
            {
                "thread_id": tid,
                "subject": str(item.get("subject") or ""),
                "create_date_utc": str(item.get("create_date_utc") or item.get("createDate") or ""),
                "last_reply_date_utc": str(item.get("last_reply_date_utc") or item.get("lastReplyDate") or ""),
            }
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO threads (
                    thread_id, account_id, case_id, subject, created_by, owner_user_id,
                    create_date_utc, last_reply_date_utc, last_reply_name, last_reply_preview,
                    has_call, is_new, message_count, timezone, source, content_sha256, raw_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    tid,
                    str(item.get("account_id") or "default"),
                    str(item.get("case_id") or item.get("caseID") or ""),
                    str(item.get("subject") or "(No Subject)"),
                    str(item.get("created_by") or item.get("createdBy") or ""),
                    str(item.get("owner_user_id") or item.get("ownerUserID") or ""),
                    str(item.get("create_date_utc") or item.get("createDate") or ""),
                    str(item.get("last_reply_date_utc") or item.get("lastReplyDate") or ""),
                    str(item.get("last_reply_name") or item.get("lastReplyName") or ""),
                    str(item.get("last_reply_preview") or item.get("lastReplyPreview") or ""),
                    1 if item.get("has_call") or item.get("hasCall") else 0,
                    1 if item.get("is_new") or item.get("isNew") else 0,
                    int(item.get("message_count") or 0),
                    str(item.get("timezone") or item.get("timeZoneIdentifier") or ""),
                    str(item.get("source") or "live_api"),
                    rec_hash,
                    json.dumps(item.get("raw") or item, ensure_ascii=False),
                    now,
                ),
            )
            self._upsert_fts(
                conn,
                entity_type="thread",
                entity_id=tid,
                thread_id=tid,
                title=str(item.get("subject") or ""),
                author=str(item.get("created_by") or item.get("createdBy") or ""),
                body=str(item.get("last_reply_preview") or item.get("lastReplyPreview") or ""),
                timestamp_utc=str(item.get("last_reply_date_utc") or item.get("lastReplyDate") or ""),
            )
        return {"thread_id": tid, "content_sha256": rec_hash}

    def upsert_message(self, item: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        mid = str(item.get("message_id") or item.get("itemID") or item.get("itemId") or "").strip()
        tid = str(item.get("thread_id") or item.get("threadID") or item.get("threadId") or "").strip()
        if not mid or not tid:
            raise ValueError("message_id and thread_id are required")
        body = str(item.get("body") if item.get("body") is not None else item.get("message") or "")
        sent_utc = str(item.get("sent_at_utc") or item.get("entryDateUtc") or item.get("entryDate") or "")
        viewed_utc = str(item.get("viewed_at_utc") or item.get("altEntryDateUtc") or "")
        sender_name = str(item.get("sender_name") or item.get("name") or "")
        rec_hash = sha256_record(
            {
                "message_id": mid,
                "thread_id": tid,
                "sender_name": sender_name,
                "sent_at_utc": sent_utc,
                "viewed_at_utc": viewed_utc,
                "body": body,
            }
        )
        atts = item.get("attachments") or []
        att_count = int(item.get("attachment_count") or (len(atts) if isinstance(atts, list) else 0))
        sent_score = item.get("sentiment_score")
        if isinstance(sent_score, dict):
            sent_score = str(sent_score.get("score") or "")
        else:
            sent_score = str(sent_score or "")

        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO messages (
                    message_id, thread_id, account_id, case_id, item_type,
                    sender_user_id, sender_name, sender_initials, body,
                    sent_at_utc, sent_at_local, viewed_at_utc, sentiment_score,
                    attachment_count, source, content_sha256, raw_json, ingested_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    mid,
                    tid,
                    str(item.get("account_id") or "default"),
                    str(item.get("case_id") or item.get("caseID") or ""),
                    str(item.get("item_type") or item.get("itemType") or "Message"),
                    str(item.get("sender_user_id") or item.get("userID") or item.get("userId") or ""),
                    sender_name,
                    str(item.get("sender_initials") or item.get("initials") or ""),
                    body,
                    sent_utc,
                    str(item.get("sent_at_local") or item.get("entryDate") or ""),
                    viewed_utc,
                    sent_score,
                    att_count,
                    str(item.get("source") or "live_api"),
                    rec_hash,
                    json.dumps(item.get("raw") or item, ensure_ascii=False),
                    now,
                ),
            )
            conn.execute(
                "UPDATE threads SET message_count = (SELECT COUNT(*) FROM messages WHERE thread_id = ?) WHERE thread_id = ?",
                (tid, tid),
            )
            self._upsert_fts(
                conn,
                entity_type="message",
                entity_id=mid,
                thread_id=tid,
                title="",
                author=sender_name,
                body=body,
                timestamp_utc=sent_utc,
            )
        return {"message_id": mid, "thread_id": tid, "content_sha256": rec_hash}

    def list_threads(
        self,
        *,
        account_id: str = "",
        query: str = "",
        limit: int = 50,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        pol = self._policy()
        sql = "SELECT * FROM threads WHERE 1=1"
        params: list[Any] = []
        if account_id:
            sql += " AND account_id = ?"
            params.append(account_id)
        if query:
            sql += " AND (subject LIKE ? OR last_reply_preview LIKE ? OR created_by LIKE ?)"
            q = f"%{query}%"
            params.extend([q, q, q])
        sql += " ORDER BY COALESCE(NULLIF(last_reply_date_utc, ''), create_date_utc, updated_at) DESC LIMIT ? OFFSET ?"
        params.extend([max(1, min(int(limit), 500)), max(0, int(offset))])
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                if pol.is_ignored(account_id=d["account_id"], thread_id=d["thread_id"], case_id=d.get("case_id", "")):
                    continue
                d["subject"] = pol.redact_text(d.get("subject"))
                d["last_reply_preview"] = pol.redact_text(d.get("last_reply_preview"))
                d.pop("raw_json", None)
                out.append(d)
            return out

    def get_thread_messages(
        self,
        thread_id: str,
        *,
        limit: int = 500,
        date_from: str = "",
        date_to: str = "",
    ) -> dict[str, Any]:
        pol = self._policy()
        pol.assert_allowed(thread_id=thread_id)
        with self._connect() as conn:
            trow = conn.execute("SELECT * FROM threads WHERE thread_id = ?", (str(thread_id),)).fetchone()
            thread = dict(trow) if trow else {"thread_id": str(thread_id), "subject": ""}
            if thread.get("case_id"):
                pol.assert_allowed(account_id=thread.get("account_id", ""), thread_id=str(thread_id), case_id=thread.get("case_id", ""))
            thread.pop("raw_json", None)
            thread["subject"] = pol.redact_text(thread.get("subject"))

            sql = "SELECT * FROM messages WHERE thread_id = ?"
            params: list[Any] = [str(thread_id)]
            if date_from:
                sql += " AND sent_at_utc >= ?"
                params.append(date_from)
            if date_to:
                sql += " AND sent_at_utc <= ?"
                params.append(date_to)
            sql += " ORDER BY sent_at_utc ASC, message_id ASC LIMIT ?"
            params.append(max(1, min(int(limit), 2000)))
            mrows = conn.execute(sql, params).fetchall()

            att_rows = conn.execute("SELECT * FROM attachments WHERE thread_id = ?", (str(thread_id),)).fetchall()
            atts_by_msg: dict[str, list[dict[str, Any]]] = {}
            for ar in att_rows:
                ad = dict(ar)
                ad.pop("raw_json", None)
                atts_by_msg.setdefault(str(ad.get("message_id") or ""), []).append(ad)

            messages = []
            for mr in mrows:
                md = dict(mr)
                md.pop("raw_json", None)
                md["body"] = pol.redact_text(md.get("body"))
                md["attachments"] = atts_by_msg.get(str(md["message_id"]), [])
                messages.append(md)
            return {"thread": thread, "messages": messages, "count": len(messages)}

    # --- Attachments ---
    def upsert_attachment(self, item: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        aid = str(item.get("attachment_id") or item.get("itemID") or item.get("itemId") or "").strip()
        if not aid:
            aid = sha256_record({"fn": item.get("file_name") or item.get("fileName"), "tid": item.get("thread_id")})[:16]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO attachments (
                    attachment_id, account_id, thread_id, message_id, journal_id,
                    file_name, file_extension, mime_type, file_size, blob_name,
                    upload_date_utc, local_path, file_sha256, source, raw_json, ingested_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    aid,
                    str(item.get("account_id") or "default"),
                    str(item.get("thread_id") or item.get("threadID") or ""),
                    str(item.get("message_id") or item.get("replyID") or ""),
                    str(item.get("journal_id") or ""),
                    str(item.get("file_name") or item.get("fileName") or ""),
                    str(item.get("file_extension") or item.get("fileExtension") or ""),
                    str(item.get("mime_type") or item.get("mimeType") or ""),
                    int(item.get("file_size") or item.get("fileSize") or 0),
                    str(item.get("blob_name") or item.get("blobName") or ""),
                    str(item.get("upload_date_utc") or item.get("uploadDateTimeUtc") or ""),
                    str(item.get("local_path") or ""),
                    str(item.get("file_sha256") or ""),
                    str(item.get("source") or "live_api"),
                    json.dumps(item.get("raw") or item, ensure_ascii=False),
                    now,
                ),
            )
            self._upsert_fts(
                conn,
                entity_type="attachment",
                entity_id=aid,
                thread_id=str(item.get("thread_id") or item.get("threadID") or ""),
                title=str(item.get("file_name") or item.get("fileName") or ""),
                author="",
                body=str(item.get("mime_type") or ""),
                timestamp_utc=str(item.get("upload_date_utc") or item.get("uploadDateTimeUtc") or ""),
            )
        return {"attachment_id": aid}

    def list_attachments(self, *, thread_id: str = "", limit: int = 100) -> list[dict[str, Any]]:
        pol = self._policy()
        sql = "SELECT * FROM attachments WHERE 1=1"
        params: list[Any] = []
        if thread_id:
            pol.assert_allowed(thread_id=thread_id)
            sql += " AND thread_id = ?"
            params.append(str(thread_id))
        sql += " ORDER BY upload_date_utc DESC, ingested_at DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                if pol.is_ignored(account_id=d["account_id"], thread_id=d.get("thread_id", "")):
                    continue
                d.pop("raw_json", None)
                out.append(d)
            return out

    # --- Accountable Calling ---
    def upsert_call(self, item: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        cid = str(item.get("call_id") or item.get("id") or item.get("callLogId") or "").strip()
        if not cid:
            cid = sha256_record({"started": item.get("started_at_utc"), "caller": item.get("caller_name")})[:16]
        transcript = str(item.get("transcript_text") or "")
        rec_hash = sha256_record(
            {
                "call_id": cid,
                "call_type": str(item.get("call_type") or "audio"),
                "started_at_utc": str(item.get("started_at_utc") or ""),
                "duration_seconds": int(item.get("duration_seconds") or 0),
                "transcript_text": transcript,
            }
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO calls (
                    call_id, account_id, case_id, thread_id, call_type, direction,
                    caller_name, callee_name, started_at_utc, ended_at_utc,
                    duration_seconds, status, has_recording, recording_local_path,
                    recording_sha256, transcript_text, transcript_source,
                    diarized_transcript_path, source, content_sha256, raw_json, ingested_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cid,
                    str(item.get("account_id") or "default"),
                    str(item.get("case_id") or ""),
                    str(item.get("thread_id") or ""),
                    str(item.get("call_type") or "audio"),
                    str(item.get("direction") or ""),
                    str(item.get("caller_name") or ""),
                    str(item.get("callee_name") or ""),
                    str(item.get("started_at_utc") or ""),
                    str(item.get("ended_at_utc") or ""),
                    int(item.get("duration_seconds") or 0),
                    str(item.get("status") or ""),
                    1 if item.get("has_recording") else 0,
                    str(item.get("recording_local_path") or ""),
                    str(item.get("recording_sha256") or ""),
                    transcript,
                    str(item.get("transcript_source") or ""),
                    str(item.get("diarized_transcript_path") or ""),
                    str(item.get("source") or "live_api"),
                    rec_hash,
                    json.dumps(item.get("raw") or item, ensure_ascii=False),
                    now,
                ),
            )
            self._upsert_fts(
                conn,
                entity_type="call",
                entity_id=cid,
                thread_id=str(item.get("thread_id") or ""),
                title=f"{item.get('call_type', 'audio')} call ({item.get('status', '')})",
                author=f"{item.get('caller_name', '')} -> {item.get('callee_name', '')}".strip(),
                body=transcript,
                timestamp_utc=str(item.get("started_at_utc") or ""),
            )
        return {"call_id": cid, "content_sha256": rec_hash}

    def list_calls(self, *, date_from: str = "", date_to: str = "", limit: int = 100) -> list[dict[str, Any]]:
        pol = self._policy()
        sql = "SELECT * FROM calls WHERE 1=1"
        params: list[Any] = []
        if date_from:
            sql += " AND started_at_utc >= ?"
            params.append(date_from)
        if date_to:
            sql += " AND started_at_utc <= ?"
            params.append(date_to)
        sql += " ORDER BY started_at_utc DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                if pol.is_ignored(account_id=d["account_id"], thread_id=d.get("thread_id", ""), case_id=d.get("case_id", "")):
                    continue
                d["transcript_text"] = pol.redact_text(d.get("transcript_text"))
                d.pop("raw_json", None)
                out.append(d)
            return out

    # --- Shared Calendar ---
    def upsert_calendar_event(self, item: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        eid = str(item.get("event_id") or item.get("itemId") or item.get("id") or "").strip()
        if not eid:
            eid = sha256_record({"title": item.get("title"), "start": item.get("start_at_utc")})[:16]
        rec_hash = sha256_record(
            {
                "event_id": eid,
                "title": str(item.get("title") or ""),
                "start_at_utc": str(item.get("start_at_utc") or ""),
                "end_at_utc": str(item.get("end_at_utc") or ""),
                "status": str(item.get("status") or "active"),
            }
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO calendar_events (
                    event_id, account_id, case_id, title, description, location,
                    category, color, start_at_utc, end_at_utc, all_day, is_recurring,
                    recurrence_rule, created_by, status, source, content_sha256, raw_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    eid,
                    str(item.get("account_id") or "default"),
                    str(item.get("case_id") or ""),
                    str(item.get("title") or ""),
                    str(item.get("description") or ""),
                    str(item.get("location") or ""),
                    str(item.get("category") or ""),
                    str(item.get("color") or ""),
                    str(item.get("start_at_utc") or ""),
                    str(item.get("end_at_utc") or ""),
                    1 if item.get("all_day") else 0,
                    1 if item.get("is_recurring") else 0,
                    str(item.get("recurrence_rule") or ""),
                    str(item.get("created_by") or ""),
                    str(item.get("status") or "active"),
                    str(item.get("source") or "live_api"),
                    rec_hash,
                    json.dumps(item.get("raw") or item, ensure_ascii=False),
                    now,
                ),
            )
            self._upsert_fts(
                conn,
                entity_type="calendar",
                entity_id=eid,
                title=str(item.get("title") or ""),
                author=str(item.get("created_by") or ""),
                body=f"{item.get('description', '')} {item.get('location', '')}".strip(),
                timestamp_utc=str(item.get("start_at_utc") or ""),
            )
        return {"event_id": eid, "content_sha256": rec_hash}

    def list_calendar_events(self, *, date_from: str = "", date_to: str = "", limit: int = 200) -> list[dict[str, Any]]:
        pol = self._policy()
        sql = "SELECT * FROM calendar_events WHERE 1=1"
        params: list[Any] = []
        if date_from:
            sql += " AND start_at_utc >= ?"
            params.append(date_from)
        if date_to:
            sql += " AND start_at_utc <= ?"
            params.append(date_to)
        sql += " ORDER BY start_at_utc ASC LIMIT ?"
        params.append(max(1, min(int(limit), 1000)))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                if pol.is_ignored(account_id=d["account_id"], case_id=d.get("case_id", "")):
                    continue
                d["title"] = pol.redact_text(d.get("title"))
                d["description"] = pol.redact_text(d.get("description"))
                d.pop("raw_json", None)
                out.append(d)
            return out

    # --- Accountable Payments (Read-Only Archive) ---
    def upsert_payment(self, item: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        pid = str(item.get("payment_id") or item.get("id") or item.get("activityId") or "").strip()
        if not pid:
            pid = sha256_record({"amt": item.get("amount_cents"), "at": item.get("created_at_utc"), "memo": item.get("memo")})[:16]
        amt_cents = int(item.get("amount_cents") or 0)
        if not amt_cents and item.get("amount") is not None:
            try:
                amt_cents = int(round(float(item["amount"]) * 100))
            except (TypeError, ValueError):
                amt_cents = 0
        rec_hash = sha256_record(
            {
                "payment_id": pid,
                "amount_cents": amt_cents,
                "status": str(item.get("status") or ""),
                "memo": str(item.get("memo") or ""),
                "created_at_utc": str(item.get("created_at_utc") or ""),
            }
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO payments (
                    payment_id, account_id, case_id, activity_type, status,
                    amount_cents, currency, direction, payer_name, payee_name,
                    category, memo, created_at_utc, completed_at_utc, due_date_utc,
                    source, content_sha256, raw_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    pid,
                    str(item.get("account_id") or "default"),
                    str(item.get("case_id") or ""),
                    str(item.get("activity_type") or ""),
                    str(item.get("status") or ""),
                    amt_cents,
                    str(item.get("currency") or "USD"),
                    str(item.get("direction") or ""),
                    str(item.get("payer_name") or ""),
                    str(item.get("payee_name") or ""),
                    str(item.get("category") or ""),
                    str(item.get("memo") or ""),
                    str(item.get("created_at_utc") or ""),
                    str(item.get("completed_at_utc") or ""),
                    str(item.get("due_date_utc") or ""),
                    str(item.get("source") or "live_api"),
                    rec_hash,
                    json.dumps(item.get("raw") or item, ensure_ascii=False),
                    now,
                ),
            )
            self._upsert_fts(
                conn,
                entity_type="payment",
                entity_id=pid,
                title=f"{item.get('activity_type', 'Payment')} ${amt_cents / 100:.2f} ({item.get('status', '')})",
                author=f"{item.get('payer_name', '')} -> {item.get('payee_name', '')}".strip(),
                body=f"{item.get('category', '')} {item.get('memo', '')}".strip(),
                timestamp_utc=str(item.get("created_at_utc") or ""),
            )
        return {"payment_id": pid, "content_sha256": rec_hash}

    def list_payments(self, *, date_from: str = "", date_to: str = "", limit: int = 200) -> list[dict[str, Any]]:
        pol = self._policy()
        sql = "SELECT * FROM payments WHERE 1=1"
        params: list[Any] = []
        if date_from:
            sql += " AND created_at_utc >= ?"
            params.append(date_from)
        if date_to:
            sql += " AND created_at_utc <= ?"
            params.append(date_to)
        sql += " ORDER BY created_at_utc DESC LIMIT ?"
        params.append(max(1, min(int(limit), 1000)))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                if pol.is_ignored(account_id=d["account_id"], case_id=d.get("case_id", "")):
                    continue
                d["amount_usd"] = round(int(d.get("amount_cents") or 0) / 100.0, 2)
                d["memo"] = pol.redact_text(d.get("memo"))
                d.pop("raw_json", None)
                out.append(d)
            return out

    # --- Info Library ---
    def upsert_info_card(self, item: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        cid = str(item.get("card_id") or item.get("id") or "").strip()
        if not cid:
            cid = sha256_record({"tab": item.get("tab_name"), "title": item.get("title")})[:16]
        rec_hash = sha256_record(
            {
                "card_id": cid,
                "tab_name": str(item.get("tab_name") or ""),
                "title": str(item.get("title") or ""),
                "body": str(item.get("body") or ""),
            }
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO info_library (
                    card_id, account_id, tab_name, section_name, title, body,
                    updated_by, updated_at_utc, source, content_sha256, raw_json, ingested_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cid,
                    str(item.get("account_id") or "default"),
                    str(item.get("tab_name") or ""),
                    str(item.get("section_name") or ""),
                    str(item.get("title") or ""),
                    str(item.get("body") or ""),
                    str(item.get("updated_by") or ""),
                    str(item.get("updated_at_utc") or now),
                    str(item.get("source") or "live_api"),
                    rec_hash,
                    json.dumps(item.get("raw") or item, ensure_ascii=False),
                    now,
                ),
            )
            self._upsert_fts(
                conn,
                entity_type="info_library",
                entity_id=cid,
                title=f"[{item.get('tab_name', '')}] {item.get('title', '')}".strip(),
                author=str(item.get("updated_by") or ""),
                body=str(item.get("body") or ""),
                timestamp_utc=str(item.get("updated_at_utc") or now),
            )
        return {"card_id": cid, "content_sha256": rec_hash}

    def list_info_library(self, *, tab_name: str = "", limit: int = 200) -> list[dict[str, Any]]:
        pol = self._policy()
        sql = "SELECT * FROM info_library WHERE 1=1"
        params: list[Any] = []
        if tab_name:
            sql += " AND LOWER(tab_name) = LOWER(?)"
            params.append(tab_name)
        sql += " ORDER BY tab_name ASC, title ASC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                if pol.is_ignored(account_id=d["account_id"]):
                    continue
                d["body"] = pol.redact_text(d.get("body"))
                d.pop("raw_json", None)
                out.append(d)
            return out

    # --- Personal Journal ---
    def upsert_journal_entry(self, item: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        jid = str(item.get("journal_id") or item.get("id") or "").strip()
        if not jid:
            jid = sha256_record({"title": item.get("title"), "date": item.get("entry_date_utc"), "body": item.get("body")})[:16]
        tags = item.get("tags") if isinstance(item.get("tags"), list) else []
        rec_hash = sha256_record(
            {
                "journal_id": jid,
                "title": str(item.get("title") or ""),
                "body": str(item.get("body") or ""),
                "entry_date_utc": str(item.get("entry_date_utc") or ""),
            }
        )
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO journal_entries (
                    journal_id, account_id, title, body, entry_date_utc, tags_json,
                    attachment_count, source, content_sha256, raw_json, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    jid,
                    str(item.get("account_id") or "default"),
                    str(item.get("title") or ""),
                    str(item.get("body") or ""),
                    str(item.get("entry_date_utc") or now),
                    json.dumps(tags, ensure_ascii=False),
                    int(item.get("attachment_count") or 0),
                    str(item.get("source") or "live_api"),
                    rec_hash,
                    json.dumps(item.get("raw") or item, ensure_ascii=False),
                    now,
                ),
            )
            self._upsert_fts(
                conn,
                entity_type="journal",
                entity_id=jid,
                title=str(item.get("title") or ""),
                author="Personal Journal",
                body=str(item.get("body") or ""),
                timestamp_utc=str(item.get("entry_date_utc") or now),
            )
        return {"journal_id": jid, "content_sha256": rec_hash}

    def list_journal_entries(self, *, date_from: str = "", date_to: str = "", limit: int = 200) -> list[dict[str, Any]]:
        pol = self._policy()
        sql = "SELECT * FROM journal_entries WHERE 1=1"
        params: list[Any] = []
        if date_from:
            sql += " AND entry_date_utc >= ?"
            params.append(date_from)
        if date_to:
            sql += " AND entry_date_utc <= ?"
            params.append(date_to)
        sql += " ORDER BY entry_date_utc DESC LIMIT ?"
        params.append(max(1, min(int(limit), 500)))
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                try:
                    tags = json.loads(d.get("tags_json") or "[]")
                except Exception:
                    tags = []
                if pol.is_ignored(account_id=d["account_id"], tags=tags):
                    continue
                d["tags"] = tags
                d["body"] = pol.redact_text(d.get("body"))
                d.pop("raw_json", None)
                d.pop("tags_json", None)
                out.append(d)
            return out

    # --- Vault Files ---
    def upsert_vault_file(self, item: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        vid = str(item.get("vault_item_id") or item.get("itemID") or item.get("id") or "").strip()
        if not vid:
            vid = sha256_record({"name": item.get("name"), "blob": item.get("blob_name")})[:16]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO vault_files (
                    vault_item_id, account_id, parent_folder_id, name, description,
                    is_folder, mime_type, file_size, blob_name, is_shared, is_starred,
                    created_at_utc, local_path, file_sha256, source, raw_json, ingested_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    vid,
                    str(item.get("account_id") or "default"),
                    str(item.get("parent_folder_id") or ""),
                    str(item.get("name") or ""),
                    str(item.get("description") or ""),
                    1 if item.get("is_folder") or item.get("isFolder") else 0,
                    str(item.get("mime_type") or item.get("mimeType") or ""),
                    int(item.get("file_size") or item.get("fileSize") or 0),
                    str(item.get("blob_name") or item.get("blobName") or ""),
                    1 if item.get("is_shared") else 0,
                    1 if item.get("is_starred") or item.get("isStarred") else 0,
                    str(item.get("created_at_utc") or item.get("createdDate") or ""),
                    str(item.get("local_path") or ""),
                    str(item.get("file_sha256") or ""),
                    str(item.get("source") or "live_api"),
                    json.dumps(item.get("raw") or item, ensure_ascii=False),
                    now,
                ),
            )
            self._upsert_fts(
                conn,
                entity_type="vault_file",
                entity_id=vid,
                title=str(item.get("name") or ""),
                author="",
                body=str(item.get("description") or ""),
                timestamp_utc=str(item.get("created_at_utc") or item.get("createdDate") or ""),
            )
        return {"vault_item_id": vid}

    def list_vault_files(self, *, limit: int = 200) -> list[dict[str, Any]]:
        pol = self._policy()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM vault_files ORDER BY is_folder DESC, created_at_utc DESC LIMIT ?",
                (max(1, min(int(limit), 500)),),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                if pol.is_ignored(account_id=d["account_id"]):
                    continue
                d.pop("raw_json", None)
                out.append(d)
            return out

    # --- Official & Local Records ---
    def upsert_record(self, item: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        rid = str(item.get("record_id") or "").strip()
        if not rid:
            rid = sha256_record({"title": item.get("title"), "sha": item.get("file_sha256"), "at": now})[:16]
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO records (
                    record_id, account_id, record_kind, title, auth_code_16,
                    date_start_utc, date_end_utc, page_count, local_path, file_sha256,
                    manifest_path, extracted_text_preview, is_official_tp_record,
                    created_at_utc, raw_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rid,
                    str(item.get("account_id") or "default"),
                    str(item.get("record_kind") or "official_certified_pdf"),
                    str(item.get("title") or ""),
                    str(item.get("auth_code_16") or ""),
                    str(item.get("date_start_utc") or ""),
                    str(item.get("date_end_utc") or ""),
                    int(item.get("page_count") or 0),
                    str(item.get("local_path") or ""),
                    str(item.get("file_sha256") or ""),
                    str(item.get("manifest_path") or ""),
                    str(item.get("extracted_text_preview") or "")[:4000],
                    1 if item.get("is_official_tp_record") else 0,
                    str(item.get("created_at_utc") or now),
                    json.dumps(item.get("raw") or item, ensure_ascii=False),
                ),
            )
            self._upsert_fts(
                conn,
                entity_type="record",
                entity_id=rid,
                title=f"{item.get('title', '')} {item.get('auth_code_16', '')}".strip(),
                author="Official Certified PDF" if item.get("is_official_tp_record") else "Local SHA-256 PDF Export",
                body=str(item.get("extracted_text_preview") or "")[:4000],
                timestamp_utc=str(item.get("created_at_utc") or now),
            )
        return {"record_id": rid, "file_sha256": str(item.get("file_sha256") or "")}

    def list_records(self, *, limit: int = 100) -> list[dict[str, Any]]:
        pol = self._policy()
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM records ORDER BY created_at_utc DESC LIMIT ?",
                (max(1, min(int(limit), 500)),),
            ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                if pol.is_ignored(account_id=d["account_id"]):
                    continue
                d.pop("raw_json", None)
                out.append(d)
            return out

    # --- Drafts ---
    def save_draft(
        self,
        *,
        body: str,
        subject: str = "",
        thread_id: str = "",
        account_id: str = "default",
        attachments: list[str] | None = None,
        biff_result: dict[str, Any] | None = None,
        draft_id: str = "",
    ) -> dict[str, Any]:
        now = utc_now_iso()
        did = draft_id.strip() or f"draft_{sha256_record({'s': subject, 'b': body, 't': now})[:12]}"
        biff = biff_result or {}
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO drafts (
                    draft_id, account_id, thread_id, subject, body, attachments_json,
                    biff_score, biff_risk, biff_json, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 'draft', ?, ?)
                """,
                (
                    did,
                    account_id or "default",
                    thread_id,
                    subject,
                    body,
                    json.dumps(list(attachments or []), ensure_ascii=False),
                    int(biff.get("biff_score") or 0),
                    str(biff.get("risk_level") or "unknown"),
                    json.dumps(biff, ensure_ascii=False),
                    now,
                    now,
                ),
            )
        return self.get_draft(did) or {"draft_id": did}

    def get_draft(self, draft_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM drafts WHERE draft_id = ?", (draft_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            d["attachments"] = json.loads(d.pop("attachments_json", "[]") or "[]")
            d["biff"] = json.loads(d.pop("biff_json", "{}") or "{}")
            return d

    def list_drafts(self, *, status: str = "") -> list[dict[str, Any]]:
        sql = "SELECT * FROM drafts"
        params: list[Any] = []
        if status:
            sql += " WHERE status = ?"
            params.append(status)
        sql += " ORDER BY updated_at DESC"
        with self._connect() as conn:
            rows = conn.execute(sql, params).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                d["attachments"] = json.loads(d.pop("attachments_json", "[]") or "[]")
                d["biff"] = json.loads(d.pop("biff_json", "{}") or "{}")
                out.append(d)
            return out

    def mark_draft_status(self, draft_id: str, status: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute(
                "UPDATE drafts SET status = ?, updated_at = ? WHERE draft_id = ?",
                (status, utc_now_iso(), draft_id),
            )
            return cur.rowcount > 0

    def delete_draft(self, draft_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM drafts WHERE draft_id = ?", (draft_id,))
            return cur.rowcount > 0

    # --- Watch Rules ---
    @staticmethod
    def _decode_watch_rule(row: dict[str, Any]) -> dict[str, Any]:
        out = dict(row)
        try:
            cadence_obj = json.loads(str(out.get("cadence_json") or "{}"))
        except Exception:
            cadence_obj = {}
        try:
            star_obj = json.loads(str(out.get("auto_star_json") or "{}"))
        except Exception:
            star_obj = {}
        out["cadence"] = cadence_obj if isinstance(cadence_obj, dict) else {}
        out["autoStar"] = star_obj if isinstance(star_obj, dict) else {}
        out["hot_thread"] = bool(out.get("hot_thread"))
        return out

    def upsert_watch_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        now = utc_now_iso()
        rid = str(rule.get("rule_id") or "").strip() or f"watch_{sha256_record({'n': rule.get('name'), 't': now})[:10]}"
        cadence_obj = rule.get("cadence") if isinstance(rule.get("cadence"), dict) else {}
        auto_star_obj = rule.get("autoStar") if isinstance(rule.get("autoStar"), dict) else {}
        with self._connect() as conn:
            conn.execute(
                """
                INSERT OR REPLACE INTO watch_rules (
                    rule_id, name, module, keyword, sender_filter, thread_filter,
                    notify_speech, notify_agent_board, board_channel,
                    cadence_json, auto_star_json, hot_thread,
                    enabled, last_triggered_at, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rid,
                    str(rule.get("name") or "New Activity Alert"),
                    str(rule.get("module") or "messages"),
                    str(rule.get("keyword") or ""),
                    str(rule.get("sender_filter") or ""),
                    str(rule.get("thread_filter") or ""),
                    1 if rule.get("notify_speech", True) else 0,
                    1 if rule.get("notify_agent_board", True) else 0,
                    str(rule.get("board_channel") or "#announcements"),
                    json.dumps(cadence_obj, ensure_ascii=False),
                    json.dumps(auto_star_obj, ensure_ascii=False),
                    1 if rule.get("hot_thread", bool(rule.get("thread_filter"))) else 0,
                    1 if rule.get("enabled", True) else 0,
                    str(rule.get("last_triggered_at") or ""),
                    str(rule.get("created_at") or now),
                ),
            )
        return self.get_watch_rule(rid) or {"rule_id": rid, **rule}

    def get_watch_rule(self, rule_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            row = conn.execute("SELECT * FROM watch_rules WHERE rule_id = ?", (rule_id,)).fetchone()
            return self._decode_watch_rule(dict(row)) if row else None

    def list_watch_rules(self) -> list[dict[str, Any]]:
        with self._connect() as conn:
            rows = conn.execute("SELECT * FROM watch_rules ORDER BY created_at DESC").fetchall()
            return [self._decode_watch_rule(dict(r)) for r in rows]

    def delete_watch_rule(self, rule_id: str) -> bool:
        with self._connect() as conn:
            cur = conn.execute("DELETE FROM watch_rules WHERE rule_id = ?", (rule_id,))
            return cur.rowcount > 0

    # --- Sync Runs ---
    def record_sync_run(
        self,
        *,
        account_id: str = "default",
        modules: list[str],
        status: str,
        counts: dict[str, Any],
        error_text: str = "",
        started_at: str = "",
    ) -> dict[str, Any]:
        now = utc_now_iso()
        rid = f"sync_{sha256_record({'a': account_id, 't': now})[:12]}"
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO sync_runs (run_id, account_id, modules_json, status, counts_json, error_text, started_at, finished_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    rid,
                    account_id,
                    json.dumps(modules),
                    status,
                    json.dumps(counts),
                    error_text,
                    started_at or now,
                    now,
                ),
            )
            conn.execute(
                "UPDATE accounts SET last_sync_at = ?, updated_at = ? WHERE account_id = ?",
                (now, now, account_id),
            )
        return {"run_id": rid, "status": status, "counts": counts, "finished_at": now}

    # --- Full-Text Search (FTS5) ---
    def search(
        self,
        query: str,
        *,
        entity_types: list[str] | None = None,
        thread_id: str = "",
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        pol = self._policy()
        q = (query or "").strip()
        if not q:
            return []
        # Sanitize FTS5 query safely
        tokens = [t.strip('"') for t in q.split() if t.strip()]
        fts_query = " ".join(f'"{t}"*' for t in tokens) if tokens else q
        sql = (
            "SELECT entity_type, entity_id, thread_id, title, author, "
            "snippet(vault_fts, 5, '[[', ']]', '...', 24) AS snippet, timestamp_utc, bm25(vault_fts) AS score "
            "FROM vault_fts WHERE vault_fts MATCH ?"
        )
        params: list[Any] = [fts_query]
        if entity_types:
            placeholders = ",".join("?" for _ in entity_types)
            sql += f" AND entity_type IN ({placeholders})"
            params.extend(entity_types)
        if thread_id:
            pol.assert_allowed(thread_id=thread_id)
            sql += " AND thread_id = ?"
            params.append(str(thread_id))
        sql += " ORDER BY score ASC LIMIT ?"
        params.append(max(1, min(int(limit), 250)))
        with self._connect() as conn:
            try:
                rows = conn.execute(sql, params).fetchall()
            except sqlite3.OperationalError:
                # Fallback LIKE query if FTS5 syntax error
                like_q = f"%{q}%"
                rows = conn.execute(
                    "SELECT entity_type, entity_id, thread_id, title, author, substr(body, 1, 240) AS snippet, timestamp_utc, 0.0 AS score "
                    "FROM vault_fts WHERE body LIKE ? OR title LIKE ? LIMIT ?",
                    (like_q, like_q, max(1, min(int(limit), 250))),
                ).fetchall()
            out = []
            for r in rows:
                d = dict(r)
                if pol.is_ignored(thread_id=d.get("thread_id", "")):
                    continue
                d["title"] = pol.redact_text(d.get("title"))
                d["snippet"] = pol.redact_text(d.get("snippet"))
                out.append(d)
            return out

    # --- Vault Stats & Integrity ---
    def get_stats(self) -> dict[str, Any]:
        tables = (
            "accounts",
            "threads",
            "messages",
            "attachments",
            "calls",
            "calendar_events",
            "payments",
            "info_library",
            "journal_entries",
            "vault_files",
            "records",
            "drafts",
            "watch_rules",
        )
        counts: dict[str, int] = {}
        with self._connect() as conn:
            for tbl in tables:
                row = conn.execute(f"SELECT COUNT(*) AS c FROM {tbl}").fetchone()
                counts[tbl] = int(row["c"]) if row else 0
            last_sync = conn.execute(
                "SELECT run_id, status, finished_at FROM sync_runs ORDER BY finished_at DESC LIMIT 1"
            ).fetchone()
        return {
            "db_path": str(self.db_path),
            "vault_dir": str(self.vault_dir),
            "exports_dir": str(self.exports_dir),
            "counts": counts,
            "last_sync": dict(last_sync) if last_sync else None,
        }
