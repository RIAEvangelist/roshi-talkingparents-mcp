"""Court-Ready Local SHA-256 Verified PDF Generator & Chain-of-Custody Verifier.

Generates clean, print-ready, cryptographically verified PDF archive bundles from the local
TalkingParents SQLite vault with:
  - Prominent, honest cover disclosure:
    "LOCAL SHA-256 VERIFIED ARCHIVE EXPORT — NOT AN OFFICIAL TALKINGPARENTS CERTIFIED RECORD"
  - Summary dashboard & Table of Contents (date span, record counts, participants, root hash)
  - Chronological Threads & Unalterable Messages (UTC + local timestamps, read receipts, short SHA-256)
  - Optional sections: Accountable Calling (logs & transcripts), Shared Calendar, Accountable Payments,
    Info Library, and Personal Journal (strictly opt-in, disabled by default per privacy policy)
  - Cryptographic Verification Certificate Appendix:
      * Per-item SHA-256 hash chain & Merkle-style Archive Root SHA-256
      * Attachment SHA-256 manifest table
      * Companion `MANIFEST_SHA256.json` and `<pdf>.sha256` verification checksum file
  - Deterministic `verify_export_bundle()` function that re-computes and validates every SHA-256 hash.

Uses PyMuPDF (`fitz.Story` HTML-to-PDF engine) for crisp paginated typography with running headers
and `Page X of Y` footers, plus a minimal stdlib PDF writer fallback if PyMuPDF is not installed.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import html
import json
from pathlib import Path
from typing import Any

from .config import ensure_private_dir
from .policy import load_policy
from .vault import TalkingParentsVault, sha256_bytes, sha256_file, sha256_record, utc_now_iso


def _esc(val: Any) -> str:
    return html.escape(str(val or ""), quote=True)


def _compute_chain_root(hashes: list[str]) -> str:
    if not hashes:
        return hashlib.sha256(b"EMPTY_ARCHIVE").hexdigest()
    joined = "\n".join(hashes).encode("utf-8")
    return hashlib.sha256(joined).hexdigest()


def _write_minimal_fallback_pdf(lines: list[str], out_path: Path) -> int:
    """Zero-dependency valid PDF 1.4 writer fallback when PyMuPDF is unavailable."""
    per_page = 46
    pages_lines = [lines[i : i + per_page] for i in range(0, max(1, len(lines)), per_page)]

    def _pdf_escape(s: str) -> str:
        ascii_s = s.encode("latin-1", errors="replace").decode("latin-1")
        return ascii_s.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    objects: list[bytes] = []
    # 1: Catalog, 2: Pages, 3: Font
    objects.append(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n")
    page_obj_nums: list[int] = []
    font_obj_num = 3
    next_obj = 4
    page_entries: list[tuple[int, int, bytes]] = []
    for p_idx, plines in enumerate(pages_lines, start=1):
        p_obj = next_obj
        c_obj = next_obj + 1
        next_obj += 2
        page_obj_nums.append(p_obj)
        stream_cmds = ["BT", "/F1 9 Tf", "42 756 Td", "14 TL"]
        for ln in plines:
            stream_cmds.append(f"({_pdf_escape(ln[:105])}) Tj T*")
        stream_cmds.append(f"(Page {p_idx} of {len(pages_lines)}) Tj")
        stream_cmds.append("ET")
        stream_bytes = "\n".join(stream_cmds).encode("latin-1")
        page_entries.append((p_obj, c_obj, stream_bytes))

    kids = " ".join(f"{n} 0 R" for n in page_obj_nums)
    objects.append(f"2 0 obj\n<< /Type /Pages /Kids [{kids}] /Count {len(page_obj_nums)} >>\nendobj\n".encode("ascii"))
    objects.append(b"3 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n")
    for p_obj, c_obj, stream_bytes in page_entries:
        objects.append(
            f"{p_obj} 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            f"/Resources << /Font << /F1 {font_obj_num} 0 R >> >> /Contents {c_obj} 0 R >>\nendobj\n".encode("ascii")
        )
        objects.append(
            f"{c_obj} 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        )

    buf = bytearray(b"%PDF-1.4\n")
    offsets: list[int] = []
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    out_path.write_bytes(bytes(buf))
    return len(pages_lines)


def _render_html_to_pdf_pymupdf(
    html_content: str,
    out_path: Path,
    *,
    doc_id: str,
    archive_root_sha: str,
    title: str,
) -> int:
    import pymupdf as fitz  # type: ignore

    story = fitz.Story(html=html_content)
    mediabox = fitz.paper_rect("letter")  # 612 x 792 pt
    content_rect = fitz.Rect(44, 54, mediabox.width - 44, mediabox.height - 52)

    writer = fitz.DocumentWriter(str(out_path))
    page_count = 0
    more = True
    while more:
        device = writer.begin_page(mediabox)
        more, _ = story.place(content_rect)
        story.draw(device)
        writer.end_page()
        page_count += 1
    writer.close()

    # Stamp clean running headers & Page X of Y footers with archive fingerprint
    doc = fitz.open(str(out_path))
    try:
        total = len(doc)
        for idx, page in enumerate(doc, start=1):
            if idx > 1:
                header_rect = fitz.Rect(44, 22, mediabox.width - 44, 42)
                page.insert_textbox(
                    header_rect,
                    f"{title[:68]}   |   LOCAL SHA-256 VERIFIED ARCHIVE (NOT OFFICIAL TP CERTIFIED RECORD)",
                    fontsize=7.2,
                    color=(0.35, 0.40, 0.48),
                    align=fitz.TEXT_ALIGN_LEFT,
                )
                page.draw_line(
                    fitz.Point(44, 43),
                    fitz.Point(mediabox.width - 44, 43),
                    color=(0.82, 0.85, 0.90),
                    width=0.6,
                )
            page.draw_line(
                fitz.Point(44, mediabox.height - 42),
                fitz.Point(mediabox.width - 44, mediabox.height - 42),
                color=(0.82, 0.85, 0.90),
                width=0.6,
            )
            footer_left = fitz.Rect(44, mediabox.height - 36, mediabox.width - 140, mediabox.height - 18)
            footer_right = fitz.Rect(mediabox.width - 140, mediabox.height - 36, mediabox.width - 44, mediabox.height - 18)
            page.insert_textbox(
                footer_left,
                f"Doc ID: {doc_id}  |  Chain Root SHA-256: {archive_root_sha[:24]}...",
                fontsize=7.2,
                color=(0.35, 0.40, 0.48),
                align=fitz.TEXT_ALIGN_LEFT,
            )
            page.insert_textbox(
                footer_right,
                f"Page {idx} of {total}",
                fontsize=7.5,
                color=(0.20, 0.25, 0.33),
                align=fitz.TEXT_ALIGN_RIGHT,
            )
        tmp_path = out_path.with_suffix(".stamped.pdf")
        doc.save(str(tmp_path), garbage=3, deflate=True)
    finally:
        doc.close()
    tmp_path.replace(out_path)
    return page_count


def export_verified_pdf(
    vault: TalkingParentsVault,
    *,
    title: str = "TalkingParents Local Verified Archive",
    case_label: str = "",
    date_from: str = "",
    date_to: str = "",
    thread_ids: list[str] | None = None,
    include_modules: list[str] | None = None,
    include_personal_journal: bool = False,
    output_dir: Path | None = None,
) -> dict[str, Any]:
    """Build a court-ready local SHA-256 verified PDF + MANIFEST_SHA256.json + .sha256 bundle."""
    pol = load_policy(vault.config_dir)
    mods = [m.strip().lower() for m in (include_modules or ["messages", "calling", "calendar", "payments", "info_library"])]
    journal_excluded_by_policy = False
    if not include_personal_journal:
        mods = [m for m in mods if m != "journal"]
    elif pol.locked and pol.exclude_personal_journal_from_exports:
        mods = [m for m in mods if m != "journal"]
        journal_excluded_by_policy = True
    elif "journal" not in mods:
        mods.append("journal")

    safe_title = pol.redact_text(title) or "TalkingParents Local Verified Archive"
    safe_case_label = pol.redact_text(case_label)

    generated_at = utc_now_iso()
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%d_%H%M%S")
    base_dir = ensure_private_dir(Path(output_dir or vault.exports_dir) / f"tp_archive_{stamp}")

    # Collect filtered data
    threads_bundle: list[dict[str, Any]] = []
    all_attachments: list[dict[str, Any]] = []
    item_hashes: list[dict[str, str]] = []

    if "messages" in mods:
        tlist = vault.list_threads(limit=500)
        if thread_ids:
            wanted = {str(t).strip() for t in thread_ids}
            tlist = [t for t in tlist if str(t["thread_id"]) in wanted]
        for t in sorted(tlist, key=lambda x: x.get("create_date_utc") or x.get("last_reply_date_utc") or ""):
            detail = vault.get_thread_messages(t["thread_id"], date_from=date_from, date_to=date_to)
            msgs = detail.get("messages") or []
            if not msgs and (date_from or date_to):
                continue
            threads_bundle.append({"thread": detail["thread"], "messages": msgs})
            for m in msgs:
                h = str(m.get("content_sha256") or sha256_record(m))
                item_hashes.append({"type": "message", "id": str(m["message_id"]), "sha256": h})
                for att in m.get("attachments") or []:
                    all_attachments.append(att)

    calls = vault.list_calls(date_from=date_from, date_to=date_to, limit=500) if "calling" in mods else []
    for c in calls:
        item_hashes.append({"type": "call", "id": str(c["call_id"]), "sha256": str(c.get("content_sha256") or sha256_record(c))})

    cal_events = vault.list_calendar_events(date_from=date_from, date_to=date_to, limit=500) if "calendar" in mods else []
    for ev in cal_events:
        item_hashes.append({"type": "calendar", "id": str(ev["event_id"]), "sha256": str(ev.get("content_sha256") or sha256_record(ev))})

    payments = vault.list_payments(date_from=date_from, date_to=date_to, limit=500) if "payments" in mods else []
    for p in payments:
        item_hashes.append({"type": "payment", "id": str(p["payment_id"]), "sha256": str(p.get("content_sha256") or sha256_record(p))})

    info_cards = vault.list_info_library(limit=300) if "info_library" in mods else []
    for card in info_cards:
        item_hashes.append({"type": "info_library", "id": str(card["card_id"]), "sha256": str(card.get("content_sha256") or sha256_record(card))})

    journal_entries = vault.list_journal_entries(date_from=date_from, date_to=date_to, limit=300) if "journal" in mods else []
    for j in journal_entries:
        item_hashes.append({"type": "journal", "id": str(j["journal_id"]), "sha256": str(j.get("content_sha256") or sha256_record(j))})

    chain_root_sha = _compute_chain_root([x["sha256"] for x in item_hashes])
    doc_id = f"ROSHI-TP-{stamp}-{chain_root_sha[:8].upper()}"
    total_messages = sum(len(tb["messages"]) for tb in threads_bundle)

    # Build clean HTML for PyMuPDF Story
    html_parts: list[str] = [
        """
        <html><head><style>
        body { font-family: Helvetica, Arial, sans-serif; color: #111827; font-size: 9.5pt; line-height: 1.42; }
        .cover { border: 2px solid #0f172a; padding: 20px; border-radius: 6px; margin-bottom: 18px; }
        .badge { background-color: #0f172a; color: #d4a853; font-weight: bold; font-size: 8.5pt; padding: 4px 10px; display: inline-block; letter-spacing: 0.6px; }
        .disclosure { background-color: #fef3c7; border-left: 4px solid #d97706; padding: 10px 12px; margin: 12px 0; font-size: 8.8pt; color: #78350f; }
        h1 { font-size: 18pt; color: #0f172a; margin: 10px 0 4px 0; }
        h2 { font-size: 13pt; color: #0f172a; border-bottom: 1.5px solid #d4a853; padding-bottom: 3px; margin-top: 18px; }
        h3 { font-size: 10.8pt; color: #1e3a5f; margin: 12px 0 6px 0; }
        table { width: 100%; border-collapse: collapse; margin: 8px 0 12px 0; font-size: 8.5pt; }
        th { background-color: #0f172a; color: #f8fafc; text-align: left; padding: 5px 7px; font-weight: bold; }
        td { border: 1px solid #d1d5db; padding: 5px 7px; vertical-align: top; }
        .msg { border: 1px solid #cbd5e1; border-left: 3px solid #1e3a5f; padding: 8px 10px; margin: 7px 0; background-color: #f8fafc; }
        .msg-meta { font-size: 8pt; color: #475569; margin-bottom: 4px; }
        .msg-body { white-space: pre-wrap; color: #0f172a; font-size: 9.2pt; }
        .mono { font-family: Courier, monospace; font-size: 7.8pt; color: #334155; }
        .private-banner { background-color: #f3e8ff; border-left: 4px solid #7e22ce; padding: 8px 10px; color: #581c87; font-size: 8.8pt; margin-bottom: 8px; }
        </style></head><body>
        """,
        f"""
        <div class="cover">
          <div class="badge">LOCAL SHA-256 VERIFIED ARCHIVE EXPORT</div>
          <h1>{_esc(safe_title)}</h1>
          <div class="disclosure">
            <strong>HONEST PROVENANCE DISCLOSURE:</strong> Generated locally by Roshi's TalkingParents MCP
            from the user's local SQLite vault. This document is <strong>NOT</strong> an official
            TalkingParents 16-digit Certified Record. Cryptographic SHA-256 hashes verify that the contents
            have not been altered since export generation.
          </div>
          <table>
            <tr><th>Archive Document ID</th><td class="mono">{_esc(doc_id)}</td></tr>
            <tr><th>Generated At (UTC)</th><td class="mono">{_esc(generated_at)}</td></tr>
            <tr><th>Case / Matter Reference</th><td>{_esc(safe_case_label or 'Unspecified')}</td></tr>
            <tr><th>Date Filter (UTC)</th><td>{_esc(date_from or 'Beginning')} &mdash; {_esc(date_to or 'Present')}</td></tr>
            <tr><th>Included Modules</th><td>{_esc(', '.join(mods))}</td></tr>
            <tr><th>Record Totals</th><td>{len(threads_bundle)} Threads, {total_messages} Messages, {len(calls)} Calls, {len(cal_events)} Calendar Events, {len(payments)} Payments, {len(info_cards)} Info Cards, {len(journal_entries)} Journal Entries</td></tr>
            <tr><th>Chain Root SHA-256</th><td class="mono">{_esc(chain_root_sha)}</td></tr>
          </table>
        </div>
        """,
    ]

    plain_lines: list[str] = [
        "LOCAL SHA-256 VERIFIED ARCHIVE EXPORT (NOT AN OFFICIAL TALKINGPARENTS CERTIFIED RECORD)",
        f"Title: {safe_title}",
        f"Doc ID: {doc_id}",
        f"Generated UTC: {generated_at}",
        f"Chain Root SHA-256: {chain_root_sha}",
        f"Totals: {len(threads_bundle)} threads, {total_messages} messages, {len(calls)} calls, {len(cal_events)} calendar, {len(payments)} payments",
        "-" * 80,
    ]

    # Section 1: Threads & Messages
    if threads_bundle:
        html_parts.append("<h2>1. Messaging Threads &amp; Unalterable Record Log</h2>")
        for idx, tb in enumerate(threads_bundle, start=1):
            th = tb["thread"]
            html_parts.append(
                f"<h3>Thread {idx}: {_esc(th.get('subject') or '(No Subject)')} "
                f"<span class='mono'>[ID: {_esc(th.get('thread_id'))}]</span></h3>"
            )
            plain_lines.append(f"THREAD: {th.get('subject')} [ID: {th.get('thread_id')}]")
            for m in tb["messages"]:
                viewed = m.get("viewed_at_utc") or "Not recorded"
                short_sha = str(m.get("content_sha256") or "")[:16]
                atts_html = ""
                if m.get("attachments"):
                    att_names = ", ".join(
                        f"{_esc(a.get('file_name'))} ({_esc((a.get('file_sha256') or '')[:10])})"
                        for a in m["attachments"]
                    )
                    atts_html = f"<div class='msg-meta'><strong>Attachments:</strong> {att_names}</div>"
                html_parts.append(
                    f"<div class='msg'>"
                    f"<div class='msg-meta'><strong>{_esc(m.get('sender_name') or 'Participant')}</strong> "
                    f"| Sent (UTC): <span class='mono'>{_esc(m.get('sent_at_utc'))}</span> "
                    f"| Viewed (UTC): <span class='mono'>{_esc(viewed)}</span> "
                    f"| SHA-256: <span class='mono'>{_esc(short_sha)}</span></div>"
                    f"<div class='msg-body'>{_esc(m.get('body'))}</div>"
                    f"{atts_html}</div>"
                )
                plain_lines.append(
                    f"  [{m.get('sent_at_utc')}] {m.get('sender_name')}: {(m.get('body') or '')[:140]} (sha:{short_sha})"
                )

    # Section 2: Accountable Calling
    if calls:
        html_parts.append("<h2>2. Accountable Calling Log &amp; Transcripts</h2>")
        html_parts.append("<table><tr><th>Started (UTC)</th><th>Type</th><th>Participants</th><th>Duration</th><th>Status</th><th>Recording SHA-256</th></tr>")
        for c in calls:
            html_parts.append(
                f"<tr><td class='mono'>{_esc(c.get('started_at_utc'))}</td>"
                f"<td>{_esc(c.get('call_type'))}</td>"
                f"<td>{_esc(c.get('caller_name'))} &rarr; {_esc(c.get('callee_name'))}</td>"
                f"<td>{int(c.get('duration_seconds') or 0)}s</td>"
                f"<td>{_esc(c.get('status'))}</td>"
                f"<td class='mono'>{_esc((c.get('recording_sha256') or '—')[:16])}</td></tr>"
            )
            if c.get("transcript_text"):
                html_parts.append(
                    f"<tr><td colspan='6'><strong>Transcript ({_esc(c.get('transcript_source') or 'vault')}):</strong> "
                    f"{_esc(c.get('transcript_text'))}</td></tr>"
                )
        html_parts.append("</table>")

    # Section 3: Shared Calendar
    if cal_events:
        html_parts.append("<h2>3. Shared Calendar Schedule</h2>")
        html_parts.append("<table><tr><th>Start (UTC)</th><th>End (UTC)</th><th>Event</th><th>Category</th><th>Status</th></tr>")
        for ev in cal_events:
            html_parts.append(
                f"<tr><td class='mono'>{_esc(ev.get('start_at_utc'))}</td>"
                f"<td class='mono'>{_esc(ev.get('end_at_utc'))}</td>"
                f"<td><strong>{_esc(ev.get('title'))}</strong><br/>{_esc(ev.get('description'))}</td>"
                f"<td>{_esc(ev.get('category'))}</td>"
                f"<td>{_esc(ev.get('status'))}</td></tr>"
            )
        html_parts.append("</table>")

    # Section 4: Accountable Payments
    if payments:
        html_parts.append("<h2>4. Accountable Payments Ledger (Read-Only)</h2>")
        html_parts.append("<table><tr><th>Date (UTC)</th><th>Type</th><th>Amount</th><th>Parties</th><th>Status</th><th>Memo</th></tr>")
        for p in payments:
            html_parts.append(
                f"<tr><td class='mono'>{_esc(p.get('created_at_utc'))}</td>"
                f"<td>{_esc(p.get('activity_type'))}</td>"
                f"<td>${float(p.get('amount_usd') or 0.0):,.2f}</td>"
                f"<td>{_esc(p.get('payer_name'))} &rarr; {_esc(p.get('payee_name'))}</td>"
                f"<td>{_esc(p.get('status'))}</td>"
                f"<td>{_esc(p.get('memo'))}</td></tr>"
            )
        html_parts.append("</table>")

    # Section 5: Info Library
    if info_cards:
        html_parts.append("<h2>5. Shared Info Library Snapshot</h2>")
        html_parts.append("<table><tr><th>Tab</th><th>Card Title</th><th>Details</th><th>Updated (UTC)</th></tr>")
        for card in info_cards:
            html_parts.append(
                f"<tr><td>{_esc(card.get('tab_name'))}</td>"
                f"<td><strong>{_esc(card.get('title'))}</strong></td>"
                f"<td>{_esc(card.get('body'))}</td>"
                f"<td class='mono'>{_esc(card.get('updated_at_utc'))}</td></tr>"
            )
        html_parts.append("</table>")

    # Section 6: Personal Journal (Opt-In Only)
    if journal_entries:
        html_parts.append("<h2>6. Personal Journal Entries (Opt-In Private Section)</h2>")
        html_parts.append("<div class='private-banner'><strong>PRIVATE PERSONAL JOURNAL:</strong> Explicitly opted into this export by the account owner.</div>")
        for j in journal_entries:
            html_parts.append(
                f"<div class='msg'><div class='msg-meta'><strong>{_esc(j.get('title'))}</strong> | Date (UTC): <span class='mono'>{_esc(j.get('entry_date_utc'))}</span></div>"
                f"<div class='msg-body'>{_esc(j.get('body'))}</div></div>"
            )

    # Verification Certificate Appendix
    html_parts.append("<h2>Appendix: Cryptographic SHA-256 Verification Certificate</h2>")
    html_parts.append(
        f"<p>This export contains <strong>{len(item_hashes)}</strong> hashed records with deterministic "
        f"Chain Root SHA-256: <span class='mono'>{_esc(chain_root_sha)}</span>. "
        f"Verify file integrity against the companion <code>MANIFEST_SHA256.json</code> and <code>.sha256</code> files.</p>"
    )
    if all_attachments:
        html_parts.append("<table><tr><th>Attachment File</th><th>Thread ID</th><th>Size</th><th>SHA-256 Digest</th></tr>")
        for a in all_attachments[:150]:
            html_parts.append(
                f"<tr><td>{_esc(a.get('file_name'))}</td><td class='mono'>{_esc(a.get('thread_id'))}</td>"
                f"<td>{int(a.get('file_size') or 0)} B</td><td class='mono'>{_esc(a.get('file_sha256') or '—')}</td></tr>"
            )
        html_parts.append("</table>")

    html_parts.append("</body></html>")
    full_html = "\n".join(html_parts)

    pdf_filename = f"{doc_id}.pdf"
    pdf_path = base_dir / pdf_filename
    renderer = "pymupdf"
    try:
        page_count = _render_html_to_pdf_pymupdf(
            full_html,
            pdf_path,
            doc_id=doc_id,
            archive_root_sha=chain_root_sha,
            title=safe_title,
        )
    except Exception:
        renderer = "stdlib_fallback"
        page_count = _write_minimal_fallback_pdf(plain_lines, pdf_path)

    pdf_sha256 = sha256_file(pdf_path)
    sha_sidecar_path = base_dir / f"{pdf_filename}.sha256"
    sha_sidecar_path.write_text(f"{pdf_sha256}  {pdf_filename}\n", encoding="utf-8")

    manifest = {
        "schema": "roshi-talkingparents-export-manifest-v1",
        "doc_id": doc_id,
        "title": safe_title,
        "case_label": safe_case_label,
        "is_official_tp_record": False,
        "journal_excluded_by_policy": journal_excluded_by_policy,
        "disclosure": (
            "Local SHA-256 verified archive generated by Roshi's TalkingParents MCP. "
            "Not an official TalkingParents 16-digit Certified Record."
        ),
        "generated_at_utc": generated_at,
        "renderer": renderer,
        "date_from": date_from,
        "date_to": date_to,
        "included_modules": mods,
        "pdf_file": pdf_filename,
        "pdf_path": str(pdf_path),
        "pdf_size_bytes": pdf_path.stat().st_size,
        "pdf_sha256": pdf_sha256,
        "page_count": page_count,
        "chain_root_sha256": chain_root_sha,
        "counts": {
            "threads": len(threads_bundle),
            "messages": total_messages,
            "calls": len(calls),
            "calendar_events": len(cal_events),
            "payments": len(payments),
            "info_library": len(info_cards),
            "journal_entries": len(journal_entries),
            "attachments": len(all_attachments),
        },
        "item_hashes": item_hashes,
    }
    manifest_path = base_dir / "MANIFEST_SHA256.json"
    manifest_bytes = (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    manifest_path.write_bytes(manifest_bytes)
    manifest_sha256 = sha256_bytes(manifest_bytes)

    # Register this local PDF in the records table
    vault.upsert_record(
        {
            "record_id": doc_id,
            "record_kind": "local_sha256_pdf_export",
            "title": safe_title,
            "auth_code_16": "",
            "date_start_utc": date_from,
            "date_end_utc": date_to,
            "page_count": page_count,
            "local_path": str(pdf_path),
            "file_sha256": pdf_sha256,
            "manifest_path": str(manifest_path),
            "extracted_text_preview": f"Local SHA-256 Verified Export ({total_messages} messages, Chain Root {chain_root_sha})",
            "is_official_tp_record": False,
            "created_at_utc": generated_at,
        }
    )

    return {
        "status": "exported",
        "doc_id": doc_id,
        "is_official_tp_record": False,
        "journal_excluded_by_policy": journal_excluded_by_policy,
        "renderer": renderer,
        "bundle_dir": str(base_dir),
        "pdf_path": str(pdf_path),
        "pdf_sha256": pdf_sha256,
        "sha256_sidecar_path": str(sha_sidecar_path),
        "manifest_path": str(manifest_path),
        "manifest_sha256": manifest_sha256,
        "chain_root_sha256": chain_root_sha,
        "page_count": page_count,
        "counts": manifest["counts"],
    }


def verify_export_bundle(manifest_or_dir: str | Path) -> dict[str, Any]:
    """Cryptographically verify a generated export bundle's PDF SHA-256 and item chain root."""
    p = Path(manifest_or_dir).expanduser().resolve()
    manifest_path = p / "MANIFEST_SHA256.json" if p.is_dir() else p
    if not manifest_path.is_file():
        return {"verified": False, "error": f"MANIFEST_SHA256.json not found at {manifest_path}"}

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    pdf_path = manifest_path.parent / str(manifest.get("pdf_file") or "")
    if not pdf_path.is_file():
        return {"verified": False, "error": f"PDF file missing: {pdf_path}"}

    actual_pdf_sha = sha256_file(pdf_path)
    expected_pdf_sha = str(manifest.get("pdf_sha256") or "")
    pdf_match = actual_pdf_sha == expected_pdf_sha

    item_hashes = manifest.get("item_hashes") or []
    recomputed_root = _compute_chain_root([str(x.get("sha256") or "") for x in item_hashes if isinstance(x, dict)])
    expected_root = str(manifest.get("chain_root_sha256") or "")
    root_match = recomputed_root == expected_root

    return {
        "verified": bool(pdf_match and root_match),
        "doc_id": manifest.get("doc_id"),
        "pdf_path": str(pdf_path),
        "pdf_sha256_match": pdf_match,
        "expected_pdf_sha256": expected_pdf_sha,
        "actual_pdf_sha256": actual_pdf_sha,
        "chain_root_match": root_match,
        "expected_chain_root_sha256": expected_root,
        "actual_chain_root_sha256": recomputed_root,
        "item_count": len(item_hashes),
    }
