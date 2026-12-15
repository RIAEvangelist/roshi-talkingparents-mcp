---
name: roshi-talkingparents-mcp
description: >-
  100% local TalkingParents MCP powered by TWiN's Bridge MV3 — all 9 modules
  (Unalterable Messages, Attachments, Accountable Calling + transcription handoff,
  Shared Calendar, read-only Payments ledger, Info Library, Personal Journal, Vault
  Files, Certified PDF Records), BIFF de-escalation guard, Official 16-digit Certified
  PDF importer, court-ready local SHA-256 PDF generator, SQLite FTS5 vault, and Studio
  dashboard (https://roshi.talkingparents.local/). Use when connecting, syncing,
  searching, importing, reviewing drafts with BIFF, or exporting verified PDF archives
  from TalkingParents.
---

# Roshi's TalkingParents MCP

100% local-first TalkingParents archive, search, BIFF de-escalation, and SHA-256 verified PDF export server with first-class support for **Hermes**, **Antigravity**, **Claude Code**, **Codex**, **OpenClaw**, **VS Code**, and custom CLI/HTTP scripts.

## Core Workflows

1. **Connect via TWiN's Bridge (zero CDP prompts, zero passwords)**:
   - Run `talkingparents_doctor()` to inspect bridge, session, policy, and vault status.
   - Run `connect_talkingparents_session()` to capture the signed-in Chrome/Edge session (`authToken` + HttpOnly `refreshToken` cookie encrypted via DPAPI / local machine key). Ongoing syncs refresh tokens headlessly over `https://tpapi.talkingparents.com/`.
2. **Sync All 9 Modules into Local SHA-256 SQLite FTS5 Vault**:
   - Call `sync_talkingparents(modules=["messages", "attachments", "calling", "calendar", "payments", "info_library", "journal", "vault", "records"])`.
   - Search everything instantaneously offline via `search_talkingparents_vault(query="...")`.
3. **Import Official Certified PDF Records**:
   - Call `import_talkingparents_archive(path="...")` to vault official TalkingParents Certified PDFs (auto-detecting the 16-digit Authentication Code, computing SHA-256, and indexing threads/messages/read timestamps), plus JSON, CSV, ZIP, or folder trees.
4. **Generate Court-Ready Local SHA-256 Verified PDFs**:
   - Call `export_verified_pdf_archive(title="...", date_from="...", date_to="...")` to generate a paginated PDF with honest provenance cover disclosure, UTC timestamps, read receipts, Chain Root SHA-256 certificate appendix, `MANIFEST_SHA256.json`, and `.sha256` sidecar.
   - Verify integrity anytime with `verify_pdf_archive(manifest_or_dir="...")`.
5. **BIFF De-Escalation Review & Explicit-Confirm Unalterable Sending**:
   - Call `review_biff_draft(body="...", use_local_llm_rewrite=True)` or `send_talkingparents_message(..., dry_run=True)` first.
   - Only pass `dry_run=False, confirm=True, acknowledge_unalterable=True` after the user explicitly approves the exact text.
6. **Accountable Calling Transcription Handoff & Watch Alerts**:
   - Call `transcribe_call_recording(call_id="...", roster=[...])` to hand off vaulted call audio to `roshi-transcription-mcp`.
   - Configure `manage_watch_rules(...)` to route new-message alerts to `roshi-agent-board-mcp` (`https://roshi.board.local/`) and `roshi-speech-mcp` (`https://roshi.speech.local/`).
7. **Studio Dashboard & CLI**:
   - Open `https://roshi.talkingparents.local/` via `open_dashboard()`.
   - CLI policy lock/unlock: `roshi-talkingparents-cli policy lock | unlock | read-only-on | read-only-off`.
