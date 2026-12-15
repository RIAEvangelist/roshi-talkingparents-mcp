"""Offline Importers for TalkingParents Certified PDF Records, JSON/CSV archives, and local folders.

Supports:
  1. Official TalkingParents Certified PDF Records (`*.pdf`):
     - Computes cryptographic SHA-256 of the untouched source PDF and stores a vaulted copy.
     - Extracts text via PyMuPDF (`fitz`) with graceful fallback.
     - Detects TalkingParents' 16-digit Authentication Code, date span, page count, subjects/threads,
       individual timestamped messages (`Sent:` / `Viewed:` / `Read:`), and call log entries.
     - Indexes the full Certified PDF and parsed messages into SQLite FTS5.
  2. JSON exports (`*.json`) containing threads, messages, calls, calendar, payments, info_library, journal.
  3. CSV exports (`*.csv`) of messages or payments.
  4. ZIP archives (`*.zip`) and directory trees (recursive).
"""

from __future__ import annotations

import csv
import io
import json
import re
import zipfile
from pathlib import Path
from typing import Any

from .vault import TalkingParentsVault, sha256_bytes, sha256_record, utc_now_iso

_AUTH_CODE_RE = re.compile(
    r"(?:Authentication\s+Code|Record\s+Code|Verification\s+Code|Code)\s*[:#-]?\s*([A-Z0-9]{4}[-\s]?[A-Z0-9]{4}[-\s]?[A-Z0-9]{4}[-\s]?[A-Z0-9]{4}|\d{16})",
    re.IGNORECASE,
)
_STANDALONE_16_RE = re.compile(r"\b([A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4})\b")
_SUBJECT_RE = re.compile(r"^(?:Subject|Thread|Conversation)\s*:\s*(.+)$", re.IGNORECASE | re.MULTILINE)
_DATE_RANGE_RE = re.compile(
    r"(?:Date\s+Range|Period|From)\s*:\s*([A-Za-z0-9,/\-\s:]+?)\s+(?:to|through|-)\s+([A-Za-z0-9,/\-\s:]+)",
    re.IGNORECASE,
)
_MSG_BLOCK_RE = re.compile(
    r"(?P<sender>[A-Z][A-Za-z0-9 .,'-]{1,60}?)\s*\n"
    r"(?:Sent|Created|Date)\s*:\s*(?P<sent>[^\n]+)\n"
    r"(?:(?:Viewed|Read)\s*:\s*(?P<viewed>[^\n]+)\n)?"
    r"(?P<body>.*?)(?=\n[A-Z][A-Za-z0-9 .,'-]{1,60}?\n(?:Sent|Created|Date)\s*:|\n(?:Subject|Thread)\s*:|\Z)",
    re.DOTALL,
)


def _extract_pdf_text(pdf_path: Path) -> tuple[str, int]:
    try:
        import pymupdf as fitz  # type: ignore

        doc = fitz.open(str(pdf_path))
        pages = []
        try:
            page_count = len(doc)
            for idx in range(page_count):
                pages.append(doc[idx].get_text("text") or "")
        finally:
            doc.close()
        return "\n\n".join(pages), page_count
    except Exception:
        # Pure-Python fallback: extract readable ASCII runs
        raw = pdf_path.read_bytes()
        text = re.sub(rb"[^\x20-\x7e\r\n\t]+", b" ", raw).decode("latin-1", errors="ignore")
        page_est = max(1, raw.count(b"/Type /Page") - raw.count(b"/Type /Pages"))
        return text, page_est


def _detect_auth_code(text: str) -> str:
    m = _AUTH_CODE_RE.search(text)
    if m:
        return re.sub(r"\s+", "", m.group(1)).upper()
    m2 = _STANDALONE_16_RE.search(text)
    if m2:
        return m2.group(1).upper()
    return ""


def import_certified_pdf(
    pdf_path: str | Path,
    vault: TalkingParentsVault,
    *,
    account_id: str = "default",
    title: str = "",
) -> dict[str, Any]:
    """Import an official TalkingParents Certified PDF Record (or local PDF) into the SHA-256 vault."""
    src = Path(pdf_path).expanduser().resolve()
    if not src.is_file():
        raise FileNotFoundError(f"PDF not found: {src}")

    raw_bytes = src.read_bytes()
    stored = vault.store_blob(raw_bytes, category="records", filename=src.name)
    text, page_count = _extract_pdf_text(src)
    auth_code = _detect_auth_code(text)
    is_official = bool(
        auth_code
        or "talkingparents" in text.lower()
        and ("unalterable record" in text.lower() or "certified" in text.lower() or "authentication code" in text.lower())
    )

    date_start = ""
    date_end = ""
    dm = _DATE_RANGE_RE.search(text[:3000])
    if dm:
        date_start = dm.group(1).strip()
        date_end = dm.group(2).strip()

    rec_id = f"rec_{stored['file_sha256'][:14]}"
    rec_title = title.strip() or src.stem
    vault.upsert_record(
        {
            "record_id": rec_id,
            "account_id": account_id,
            "record_kind": "official_certified_pdf" if is_official else "imported_pdf",
            "title": rec_title,
            "auth_code_16": auth_code,
            "date_start_utc": date_start,
            "date_end_utc": date_end,
            "page_count": page_count,
            "local_path": stored["local_path"],
            "file_sha256": stored["file_sha256"],
            "extracted_text_preview": text[:4000],
            "is_official_tp_record": is_official,
            "created_at_utc": utc_now_iso(),
        }
    )

    # Parse threads & messages from extracted text
    threads_imported = 0
    messages_imported = 0

    subject_matches = list(_SUBJECT_RE.finditer(text))
    sections: list[tuple[str, str]] = []
    if subject_matches:
        for i, sm in enumerate(subject_matches):
            subj = sm.group(1).strip()
            start = sm.end()
            end = subject_matches[i + 1].start() if i + 1 < len(subject_matches) else len(text)
            sections.append((subj, text[start:end]))
    else:
        sections.append((rec_title, text))

    for sec_idx, (subj, body_chunk) in enumerate(sections):
        matches = list(_MSG_BLOCK_RE.finditer(body_chunk))
        if not matches:
            continue
        tid = f"pdf_{stored['file_sha256'][:10]}_{sec_idx + 1}"
        vault.upsert_thread(
            {
                "thread_id": tid,
                "account_id": account_id,
                "subject": subj[:240],
                "source": "certified_pdf_import",
                "create_date_utc": matches[0].group("sent").strip(),
                "last_reply_date_utc": matches[-1].group("sent").strip(),
                "last_reply_name": matches[-1].group("sender").strip(),
                "last_reply_preview": matches[-1].group("body").strip()[:200],
            }
        )
        threads_imported += 1
        for msg_idx, mm in enumerate(matches):
            sender = mm.group("sender").strip()
            sent = mm.group("sent").strip()
            viewed = (mm.group("viewed") or "").strip()
            msg_body = mm.group("body").strip()
            if not msg_body:
                continue
            mid = f"pdfmsg_{sha256_record({'tid': tid, 'i': msg_idx, 's': sent, 'a': sender})[:14]}"
            vault.upsert_message(
                {
                    "message_id": mid,
                    "thread_id": tid,
                    "account_id": account_id,
                    "sender_name": sender,
                    "sent_at_utc": sent,
                    "sent_at_local": sent,
                    "viewed_at_utc": viewed,
                    "body": msg_body,
                    "source": "certified_pdf_import",
                }
            )
            messages_imported += 1

    return {
        "status": "imported",
        "kind": "pdf",
        "record_id": rec_id,
        "title": rec_title,
        "is_official_tp_record": is_official,
        "auth_code_16": auth_code,
        "page_count": page_count,
        "file_sha256": stored["file_sha256"],
        "local_path": stored["local_path"],
        "threads_imported": threads_imported,
        "messages_imported": messages_imported,
    }


def import_json_file(
    json_path: str | Path,
    vault: TalkingParentsVault,
    *,
    account_id: str = "default",
) -> dict[str, Any]:
    """Import a structured JSON archive containing any combination of TalkingParents entities."""
    src = Path(json_path).expanduser().resolve()
    raw = json.loads(src.read_text(encoding="utf-8"))
    counts = {
        "threads": 0,
        "messages": 0,
        "attachments": 0,
        "calls": 0,
        "calendar_events": 0,
        "payments": 0,
        "info_library": 0,
        "journal_entries": 0,
        "vault_files": 0,
    }
    if isinstance(raw, list):
        raw = {"messages": raw}
    if not isinstance(raw, dict):
        raise ValueError("JSON import expects an object or list of message objects.")

    for t in raw.get("threads") or []:
        if isinstance(t, dict):
            t.setdefault("account_id", account_id)
            t.setdefault("source", "json_import")
            vault.upsert_thread(t)
            counts["threads"] += 1
    for m in raw.get("messages") or []:
        if isinstance(m, dict):
            m.setdefault("account_id", account_id)
            m.setdefault("source", "json_import")
            if not m.get("thread_id") and not m.get("threadID"):
                m["thread_id"] = f"json_{src.stem}"
                vault.upsert_thread({"thread_id": m["thread_id"], "account_id": account_id, "subject": src.stem, "source": "json_import"})
            vault.upsert_message(m)
            counts["messages"] += 1
    for a in raw.get("attachments") or []:
        if isinstance(a, dict):
            a.setdefault("account_id", account_id)
            a.setdefault("source", "json_import")
            vault.upsert_attachment(a)
            counts["attachments"] += 1
    for c in raw.get("calls") or []:
        if isinstance(c, dict):
            c.setdefault("account_id", account_id)
            c.setdefault("source", "json_import")
            vault.upsert_call(c)
            counts["calls"] += 1
    for ev in raw.get("calendar_events") or raw.get("calendar") or []:
        if isinstance(ev, dict):
            ev.setdefault("account_id", account_id)
            ev.setdefault("source", "json_import")
            vault.upsert_calendar_event(ev)
            counts["calendar_events"] += 1
    for p in raw.get("payments") or []:
        if isinstance(p, dict):
            p.setdefault("account_id", account_id)
            p.setdefault("source", "json_import")
            vault.upsert_payment(p)
            counts["payments"] += 1
    for card in raw.get("info_library") or []:
        if isinstance(card, dict):
            card.setdefault("account_id", account_id)
            card.setdefault("source", "json_import")
            vault.upsert_info_card(card)
            counts["info_library"] += 1
    for j in raw.get("journal_entries") or raw.get("journal") or []:
        if isinstance(j, dict):
            j.setdefault("account_id", account_id)
            j.setdefault("source", "json_import")
            vault.upsert_journal_entry(j)
            counts["journal_entries"] += 1
    for vf in raw.get("vault_files") or []:
        if isinstance(vf, dict):
            vf.setdefault("account_id", account_id)
            vf.setdefault("source", "json_import")
            vault.upsert_vault_file(vf)
            counts["vault_files"] += 1

    return {
        "status": "imported",
        "kind": "json",
        "source_path": str(src),
        "file_sha256": sha256_bytes(src.read_bytes()),
        "counts": counts,
    }


def import_csv_file(
    csv_path: str | Path,
    vault: TalkingParentsVault,
    *,
    account_id: str = "default",
) -> dict[str, Any]:
    """Import a CSV of TalkingParents messages or Accountable Payments."""
    src = Path(csv_path).expanduser().resolve()
    text = src.read_text(encoding="utf-8-sig", errors="replace")
    reader = csv.DictReader(io.StringIO(text))
    headers = {h.strip().lower() for h in (reader.fieldnames or []) if h}
    is_payments = "amount" in headers or "amount_cents" in headers or "payer" in headers
    imported = 0

    for idx, row in enumerate(reader):
        norm = {str(k).strip().lower(): (v or "").strip() for k, v in row.items() if k}
        if is_payments:
            vault.upsert_payment(
                {
                    "payment_id": norm.get("payment_id") or norm.get("id") or f"csvpay_{src.stem}_{idx}",
                    "account_id": account_id,
                    "activity_type": norm.get("activity_type") or norm.get("type") or "payment",
                    "status": norm.get("status") or "completed",
                    "amount": norm.get("amount") or 0,
                    "payer_name": norm.get("payer_name") or norm.get("payer") or "",
                    "payee_name": norm.get("payee_name") or norm.get("payee") or "",
                    "category": norm.get("category") or "",
                    "memo": norm.get("memo") or norm.get("description") or norm.get("notes") or "",
                    "created_at_utc": norm.get("created_at_utc") or norm.get("date") or "",
                    "source": "csv_import",
                }
            )
            imported += 1
        else:
            tid = norm.get("thread_id") or f"csv_{src.stem}"
            subj = norm.get("subject") or src.stem
            if idx == 0 or norm.get("thread_id"):
                vault.upsert_thread(
                    {
                        "thread_id": tid,
                        "account_id": account_id,
                        "subject": subj,
                        "source": "csv_import",
                    }
                )
            vault.upsert_message(
                {
                    "message_id": norm.get("message_id") or norm.get("id") or f"csvmsg_{src.stem}_{idx}",
                    "thread_id": tid,
                    "account_id": account_id,
                    "sender_name": norm.get("sender_name") or norm.get("sender") or norm.get("author") or "",
                    "sent_at_utc": norm.get("sent_at_utc") or norm.get("sent") or norm.get("date") or "",
                    "viewed_at_utc": norm.get("viewed_at_utc") or norm.get("viewed") or norm.get("read") or "",
                    "body": norm.get("body") or norm.get("message") or norm.get("text") or "",
                    "source": "csv_import",
                }
            )
            imported += 1

    return {
        "status": "imported",
        "kind": "csv_payments" if is_payments else "csv_messages",
        "source_path": str(src),
        "rows_imported": imported,
    }


def import_path(
    target_path: str | Path,
    vault: TalkingParentsVault,
    *,
    account_id: str = "default",
) -> dict[str, Any]:
    """Auto-detect and import a PDF, JSON, CSV, ZIP archive, or directory tree into the vault."""
    p = Path(target_path).expanduser().resolve()
    if not p.exists():
        raise FileNotFoundError(f"Import path does not exist: {p}")

    if p.is_file():
        suf = p.suffix.lower()
        if suf == ".pdf":
            return import_certified_pdf(p, vault, account_id=account_id)
        if suf == ".json":
            return import_json_file(p, vault, account_id=account_id)
        if suf == ".csv":
            return import_csv_file(p, vault, account_id=account_id)
        if suf == ".zip":
            extract_dir = vault.vault_dir / "_tmp_zip_import" / sha256_bytes(p.read_bytes())[:12]
            extract_dir.mkdir(parents=True, exist_ok=True)
            with zipfile.ZipFile(p, "r") as zf:
                for member in zf.infolist():
                    if member.is_dir():
                        continue
                    safe_rel = Path(*[part for part in Path(member.filename).parts if part not in ("", ".", "..")])
                    dest = (extract_dir / safe_rel).resolve()
                    if not str(dest).startswith(str(extract_dir.resolve())):
                        continue
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(zf.read(member))
            res = import_path(extract_dir, vault, account_id=account_id)
            res["archive_zip"] = str(p)
            return res
        # Store as generic vaulted attachment/file
        stored = vault.store_blob(p.read_bytes(), category="imported_files", filename=p.name)
        vf = vault.upsert_vault_file(
            {
                "vault_item_id": f"imp_{stored['file_sha256'][:14]}",
                "account_id": account_id,
                "name": p.name,
                "file_size": stored["file_size"],
                "local_path": stored["local_path"],
                "file_sha256": stored["file_sha256"],
                "created_at_utc": utc_now_iso(),
                "source": "file_import",
            }
        )
        return {"status": "imported", "kind": "vault_file", **vf, **stored}

    # Directory recursive import
    results: list[dict[str, Any]] = []
    errors: list[dict[str, str]] = []
    for child in sorted(p.rglob("*")):
        if not child.is_file():
            continue
        if child.suffix.lower() in (".pdf", ".json", ".csv", ".zip"):
            try:
                results.append(import_path(child, vault, account_id=account_id))
            except Exception as exc:
                errors.append({"path": str(child), "error": str(exc)})
    return {
        "status": "imported",
        "kind": "directory",
        "source_path": str(p),
        "files_processed": len(results),
        "errors": errors,
        "results": results,
    }
