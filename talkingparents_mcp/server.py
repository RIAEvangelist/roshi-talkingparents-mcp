"""FastMCP server for Roshi's TalkingParents MCP (stdio + Streamable HTTP).

100% Local-First TalkingParents Archive, Search, BIFF De-Escalation Guard,
Official Certified PDF Importer & Court-Ready Local SHA-256 PDF Export Studio.
"""

from __future__ import annotations

import json
import sys
from typing import Any

try:
    from mcp.server.mcpserver import MCPServer as FastMCP
except ImportError:  # pragma: no cover - mcp 1.x fallback
    from mcp.server.fastmcp import FastMCP  # type: ignore[no-redef]

from . import CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, SUPPORTED_MODULES, __version__
from .biff_guard import analyze_biff
from .desktop_app import open_dashboard_window
from .hosting import disable_intranet, enable_intranet, get_hosting_status, rotate_token
from .importers import import_path
from .pdf_export import export_verified_pdf, verify_export_bundle
from .policy import PolicyLockedError, load_policy, save_policy
from .process_identity import apply_current_process_identity
from .roshi_ecosystem import (
    get_ecosystem_status,
    request_local_llm_biff_rewrite,
    request_transcription_handoff,
)
from .talkingparents_api import (
    TalkingParentsClient,
    connect_via_twin_bridge,
    get_session_health,
    prepare_or_send_message,
    sync_talkingparents_live,
)
from .twin_bridge_client import get_twin_bridge_status
from .vault import TalkingParentsVault
from .watcher import (
    delete_watch_rule_with_hooks,
    delta_probe_threads,
    evaluate_watch_rules,
    toggle_watch_rule_with_hooks,
    upsert_watch_rule_with_hooks,
)

mcp = FastMCP(SERVICE_ID)


def _j(payload: Any) -> str:
    return json.dumps(payload, indent=2, ensure_ascii=False)


def _vault() -> TalkingParentsVault:
    return TalkingParentsVault()


@mcp.tool()
def talkingparents_doctor(account_id: str = "default") -> str:
    """Diagnose Roshi's TalkingParents MCP health, TWiN's Bridge readiness, session status, vault counts, policy, and ecosystem status."""
    v = _vault()
    pol = load_policy(v.config_dir)
    return _j(
        {
            "service_id": SERVICE_ID,
            "service_name": SERVICE_NAME,
            "version": __version__,
            "canonical_url": f"{CANONICAL_URL}/",
            "supported_modules": list(SUPPORTED_MODULES),
            "session": get_session_health(account_id, config_dir=v.config_dir),
            "twin_bridge": get_twin_bridge_status(mcp_id=SERVICE_ID),
            "vault": v.get_stats(),
            "accounts": v.list_accounts(),
            "policy": pol.to_dict(),
            "hosting": get_hosting_status(v.config_dir, port=DEFAULT_DASHBOARD_PORT),
            "ecosystem": get_ecosystem_status(),
        }
    )


@mcp.tool()
def connect_talkingparents_session(
    account_id: str = "default",
    browser: str = "chrome",
    profile_directory: str = "",
    account_hint: str = "",
) -> str:
    """Connect to your signed-in TalkingParents Chrome/Edge session via TWiN's Bridge MV3 (zero CDP popups, zero passwords collected)."""
    return _j(
        connect_via_twin_bridge(
            account_id=account_id,
            browser_id=browser,
            profile_directory=profile_directory,
            account_hint=account_hint,
            vault=_vault(),
        )
    )


@mcp.tool()
def sync_talkingparents(
    account_id: str = "default",
    modules: list[str] | None = None,
    max_pages: int = 10,
    download_attachments: bool = False,
    calendar_days_back: int = 180,
    calendar_days_ahead: int = 180,
) -> str:
    """Sync TalkingParents data (messages, attachments, calling, calendar, payments, info_library, journal, vault, records) into the local SHA-256 FTS5 vault."""
    try:
        res = sync_talkingparents_live(
            _vault(),
            account_id=account_id,
            modules=modules,
            max_pages=max_pages,
            download_attachments=download_attachments,
            calendar_days_back=calendar_days_back,
            calendar_days_ahead=calendar_days_ahead,
        )
        return _j(res)
    except Exception as exc:
        return _j({"status": "error", "error": str(exc)})


@mcp.tool()
def search_talkingparents_vault(
    query: str,
    entity_types: list[str] | None = None,
    thread_id: str = "",
    limit: int = 50,
) -> str:
    """Full-text FTS5 search across all vaulted TalkingParents messages, call transcripts, calendar events, payments, info library, journal, vault files, and Certified PDFs."""
    results = _vault().search(query, entity_types=entity_types, thread_id=thread_id, limit=limit)
    return _j({"query": query, "count": len(results), "results": results})


@mcp.tool()
def list_threads(
    account_id: str = "",
    query: str = "",
    limit: int = 50,
    offset: int = 0,
) -> str:
    """List TalkingParents conversation threads stored in the local vault."""
    items = _vault().list_threads(account_id=account_id, query=query, limit=limit, offset=offset)
    return _j({"count": len(items), "threads": items})


@mcp.tool()
def get_thread_messages(
    thread_id: str,
    limit: int = 500,
    date_from: str = "",
    date_to: str = "",
) -> str:
    """Read all vaulted messages (with UTC timestamps, viewed read receipts, attachments, and SHA-256 hashes) in a TalkingParents thread."""
    return _j(_vault().get_thread_messages(thread_id, limit=limit, date_from=date_from, date_to=date_to))


@mcp.tool()
def review_biff_draft(
    body: str,
    subject: str = "",
    use_local_llm_rewrite: bool = False,
) -> str:
    """Run local BIFF (Brief, Informative, Friendly, Firm) de-escalation & court-safety analysis on a draft TalkingParents message (optional local LLM rewrite via Roshi Model Manager)."""
    v = _vault()
    pol = load_policy(v.config_dir)
    biff = analyze_biff(body, subject=subject, max_chars=pol.max_message_chars)
    rewrite = request_local_llm_biff_rewrite(body, context=subject) if use_local_llm_rewrite else None
    return _j({"biff": biff, "local_llm_rewrite": rewrite})


@mcp.tool()
def send_talkingparents_message(
    body: str,
    thread_id: str = "",
    subject: str = "",
    account_id: str = "default",
    attachment_paths: list[str] | None = None,
    dry_run: bool = True,
    confirm: bool = False,
    acknowledge_unalterable: bool = False,
    use_local_llm_rewrite: bool = False,
) -> str:
    """Stage or send a TalkingParents reply or new thread. ALWAYS defaults to dry_run=True with BIFF de-escalation analysis; live sends require dry_run=False, confirm=True, and acknowledge_unalterable=True."""
    try:
        return _j(
            prepare_or_send_message(
                _vault(),
                body=body,
                thread_id=thread_id,
                subject=subject,
                account_id=account_id,
                attachment_paths=attachment_paths,
                dry_run=dry_run,
                confirm=confirm,
                acknowledge_unalterable=acknowledge_unalterable,
                use_local_llm_rewrite=use_local_llm_rewrite,
            )
        )
    except Exception as exc:
        return _j({"status": "blocked", "error": str(exc)})


@mcp.tool()
def manage_drafts(
    action: str = "list",
    draft_id: str = "",
    thread_id: str = "",
    subject: str = "",
    body: str = "",
) -> str:
    """Manage local TalkingParents BIFF-screened drafts (`list`, `get`, `save`, `delete`)."""
    v = _vault()
    act = (action or "list").strip().lower()
    if act == "list":
        return _j({"drafts": v.list_drafts()})
    if act == "get":
        return _j({"draft": v.get_draft(draft_id)})
    if act == "save":
        pol = load_policy(v.config_dir)
        biff = analyze_biff(body, subject=subject, max_chars=pol.max_message_chars)
        return _j({"draft": v.save_draft(body=body, subject=subject, thread_id=thread_id, biff_result=biff, draft_id=draft_id)})
    if act == "delete":
        return _j({"deleted": v.delete_draft(draft_id), "draft_id": draft_id})
    return _j({"error": f"Unknown action: {action}"})


@mcp.tool()
def list_calls(date_from: str = "", date_to: str = "", limit: int = 100) -> str:
    """List vaulted Accountable Calling records (audio/video calls, voicemails, recordings, transcripts)."""
    items = _vault().list_calls(date_from=date_from, date_to=date_to, limit=limit)
    return _j({"count": len(items), "calls": items})


@mcp.tool()
def transcribe_call_recording(call_id: str, roster: list[str] | None = None) -> str:
    """Hand off a vaulted Accountable Calling audio recording to `roshi-transcription-mcp` for local GPU speaker diarization & court-reporter transcription."""
    v = _vault()
    calls = [c for c in v.list_calls(limit=500) if str(c.get("call_id")) == str(call_id)]
    if not calls:
        return _j({"status": "not_found", "call_id": call_id})
    audio_path = str(calls[0].get("recording_local_path") or "")
    if not audio_path:
        return _j({"status": "no_local_recording", "call_id": call_id, "message": "No local audio file archived for this call yet."})
    return _j(request_transcription_handoff(audio_path, roster=roster, call_id=call_id))


@mcp.tool()
def list_calendar_events(date_from: str = "", date_to: str = "", limit: int = 200) -> str:
    """List vaulted Shared Calendar events (custody schedules, exchanges, medical/school appointments)."""
    items = _vault().list_calendar_events(date_from=date_from, date_to=date_to, limit=limit)
    return _j({"count": len(items), "events": items})


@mcp.tool()
def create_calendar_event(
    title: str,
    start_at_utc: str,
    end_at_utc: str,
    description: str = "",
    location: str = "",
    category: str = "",
    all_day: bool = False,
    account_id: str = "default",
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Preview or create a TalkingParents Shared Calendar event (defaults to dry_run=True; requires confirm=True to submit live)."""
    v = _vault()
    pol = load_policy(v.config_dir)
    payload = {
        "title": title,
        "startTimeUtc": start_at_utc,
        "endTimeUtc": end_at_utc,
        "description": description,
        "location": location,
        "category": category,
        "isAllDay": bool(all_day),
    }
    if dry_run or not confirm:
        return _j({"status": "dry_run_preview", "event": payload, "read_only_mode": pol.read_only_mode})
    try:
        pol.assert_write_allowed("calendar")
        api = TalkingParentsClient(account_id=account_id, config_dir=v.config_dir)
        resp = api.create_calendar_entry(payload)
        return _j({"status": "created", "event": payload, "api_response": resp})
    except Exception as exc:
        return _j({"status": "blocked", "error": str(exc)})


@mcp.tool()
def list_payments(date_from: str = "", date_to: str = "", limit: int = 200) -> str:
    """List vaulted Accountable Payments ledger items & reimbursement requests (strictly read-only)."""
    items = _vault().list_payments(date_from=date_from, date_to=date_to, limit=limit)
    total_usd = round(sum(float(i.get("amount_usd") or 0.0) for i in items), 2)
    return _j({"read_only": True, "count": len(items), "sum_usd": total_usd, "payments": items})


@mcp.tool()
def list_info_library(tab_name: str = "", limit: int = 200) -> str:
    """List vaulted Shared Info Library cards (medical, school, insurance, emergency contacts, sizes)."""
    items = _vault().list_info_library(tab_name=tab_name, limit=limit)
    return _j({"count": len(items), "cards": items})


@mcp.tool()
def list_journal_entries(date_from: str = "", date_to: str = "", limit: int = 200) -> str:
    """List vaulted Personal Journal entries (private account-owner notes)."""
    items = _vault().list_journal_entries(date_from=date_from, date_to=date_to, limit=limit)
    return _j({"count": len(items), "entries": items})


@mcp.tool()
def create_journal_entry(
    title: str,
    body: str,
    entry_date_utc: str = "",
    account_id: str = "default",
    dry_run: bool = True,
    confirm: bool = False,
) -> str:
    """Preview or create a private Personal Journal entry (defaults to dry_run=True; requires confirm=True to submit live)."""
    v = _vault()
    pol = load_policy(v.config_dir)
    payload = {"title": title, "body": body, "entryDateUtc": entry_date_utc}
    if dry_run or not confirm:
        return _j({"status": "dry_run_preview", "entry": payload, "read_only_mode": pol.read_only_mode})
    try:
        pol.assert_write_allowed("journal")
        api = TalkingParentsClient(account_id=account_id, config_dir=v.config_dir)
        resp = api.create_journal_entry(payload)
        return _j({"status": "created", "entry": payload, "api_response": resp})
    except Exception as exc:
        return _j({"status": "blocked", "error": str(exc)})


@mcp.tool()
def list_vault_files(limit: int = 200) -> str:
    """List vaulted TalkingParents Vault files and folders."""
    items = _vault().list_vault_files(limit=limit)
    return _j({"count": len(items), "files": items})


@mcp.tool()
def list_records(limit: int = 100) -> str:
    """List both Official TalkingParents Certified PDF Records (with 16-digit auth codes) and Local SHA-256 Verified PDF Exports."""
    items = _vault().list_records(limit=limit)
    return _j({"count": len(items), "records": items})


@mcp.tool()
def import_talkingparents_archive(path: str, account_id: str = "default") -> str:
    """Import an Official TalkingParents Certified PDF Record (with 16-digit auth code extraction), JSON, CSV, ZIP, or directory into the local SHA-256 FTS5 vault."""
    try:
        return _j(import_path(path, _vault(), account_id=account_id))
    except Exception as exc:
        return _j({"status": "error", "error": str(exc)})


@mcp.tool()
def export_verified_pdf_archive(
    title: str = "TalkingParents Local Verified Archive",
    case_label: str = "",
    date_from: str = "",
    date_to: str = "",
    thread_ids: list[str] | None = None,
    include_modules: list[str] | None = None,
    include_personal_journal: bool = False,
) -> str:
    """Generate a court-ready Local SHA-256 Verified PDF archive + MANIFEST_SHA256.json + .sha256 checksum bundle from the local vault (honestly distinguished from official TP 16-digit Certified Records)."""
    return _j(
        export_verified_pdf(
            _vault(),
            title=title,
            case_label=case_label,
            date_from=date_from,
            date_to=date_to,
            thread_ids=thread_ids,
            include_modules=include_modules,
            include_personal_journal=include_personal_journal,
        )
    )


@mcp.tool()
def verify_pdf_archive(manifest_or_dir: str) -> str:
    """Cryptographically verify a Local SHA-256 Verified PDF archive bundle against its MANIFEST_SHA256.json and chain root hash."""
    return _j(verify_export_bundle(manifest_or_dir))


@mcp.tool()
def manage_watch_rules(
    action: str = "list",
    rule_id: str = "",
    name: str = "",
    module: str = "messages",
    keyword: str = "",
    sender_filter: str = "",
    thread_filter: str = "",
    notify_speech: bool = True,
    notify_agent_board: bool = True,
    board_channel: str = "#announcements",
    enabled: bool = True,
    account_id: str = "default",
    cadence: bool | dict[str, Any] = False,
    auto_star: bool = False,
    conversation_id: str | None = None,
    hot_thread: bool = False,
    hot_threads: list[str] | None = None,
    force_all: bool = False,
    delta_probe: bool = False,
) -> str:
    """Manage TalkingParents watch rules (`list`, `upsert`, `toggle`, `delete`, `check_now`, `delta_probe`) with optional Emissary cadence & auto_star hooks."""
    v = _vault()
    act = (action or "list").strip().lower()
    if act == "list":
        return _j({"rules": v.list_watch_rules()})
    if act == "upsert":
        return _j(
            {
                "rule": upsert_watch_rule_with_hooks(
                    v,
                    {
                        "rule_id": rule_id,
                        "name": name or "TalkingParents Activity Watch",
                        "module": module,
                        "keyword": keyword,
                        "sender_filter": sender_filter,
                        "thread_filter": thread_filter,
                        "notify_speech": notify_speech,
                        "notify_agent_board": notify_agent_board,
                        "board_channel": board_channel,
                        "enabled": enabled,
                    },
                    account_id=account_id,
                    cadence=cadence,
                    auto_star=auto_star,
                    conversation_id=conversation_id,
                    hot_thread=hot_thread,
                )
            }
        )
    if act == "toggle":
        if not rule_id:
            return _j({"error": "action='toggle' requires rule_id."})
        try:
            return _j({"rule": toggle_watch_rule_with_hooks(v, rule_id, enabled)})
        except LookupError as exc:
            return _j({"error": str(exc)})
    if act == "delete":
        return _j(delete_watch_rule_with_hooks(v, rule_id))
    if act == "delta_probe":
        return _j(
            delta_probe_threads(
                v,
                account_id=account_id,
                run_live_check=True,
                hot_threads=hot_threads or (),
                force_all=force_all,
            )
        )
    if act == "check_now":
        return _j(
            evaluate_watch_rules(
                v,
                account_id=account_id,
                run_live_check=True,
                delta_probe=delta_probe,
                hot_threads=hot_threads or (),
                force_all=force_all,
            )
        )
    return _j({"error": f"Unknown action: {action}"})


@mcp.tool()
def manage_privacy_policy(
    action: str = "get",
    read_only_mode: bool | None = None,
    require_biff_review: bool | None = None,
    block_high_conflict_sends: bool | None = None,
    exclude_personal_journal_from_exports: bool | None = None,
    ignored_threads: list[str] | None = None,
    ignored_case_ids: list[str] | None = None,
) -> str:
    """Inspect or update local TalkingParents safety/privacy policy (respects CLI locks — agents cannot unlock a CLI-locked policy)."""
    v = _vault()
    pol = load_policy(v.config_dir)
    if (action or "get").strip().lower() == "get":
        return _j({"policy": pol.to_dict()})
    if read_only_mode is not None:
        pol.read_only_mode = bool(read_only_mode)
    if require_biff_review is not None:
        pol.require_biff_review = bool(require_biff_review)
    if block_high_conflict_sends is not None:
        pol.block_high_conflict_sends = bool(block_high_conflict_sends)
    if exclude_personal_journal_from_exports is not None:
        pol.exclude_personal_journal_from_exports = bool(exclude_personal_journal_from_exports)
    if ignored_threads is not None:
        pol.ignored_threads = list(ignored_threads)
    if ignored_case_ids is not None:
        pol.ignored_case_ids = list(ignored_case_ids)
    try:
        saved = save_policy(pol, v.config_dir, allow_unlock_from_cli=False)
        return _j({"status": "updated", "policy": saved.to_dict()})
    except PolicyLockedError as exc:
        return _j({"status": "policy_locked", "error": str(exc), "policy": pol.to_dict()})


@mcp.tool()
def manage_hosting(action: str = "status", port: int = DEFAULT_DASHBOARD_PORT) -> str:
    """Manage Local-Only vs Opt-In Intranet (LAN) Studio hosting (`status`, `enable_intranet`, `disable_intranet`, `rotate_token`, `start`)."""
    v = _vault()
    act = (action or "status").strip().lower()
    if act == "status":
        return _j(get_hosting_status(v.config_dir, port=port))
    if act == "enable_intranet":
        return _j(enable_intranet(v.config_dir, port=port))
    if act == "disable_intranet":
        return _j(disable_intranet(v.config_dir, port=port))
    if act == "rotate_token":
        return _j(rotate_token(v.config_dir, port=port))
    if act == "start":
        from .dashboard import ensure_dashboard_running

        return _j(ensure_dashboard_running(port=port))
    return _j({"error": f"Unknown hosting action: {action}"})


@mcp.tool()
def open_dashboard(port: int = DEFAULT_DASHBOARD_PORT) -> str:
    """Open Roshi's TalkingParents Studio desktop app window at https://roshi.talkingparents.local/."""
    from .dashboard import ensure_dashboard_running

    ensure_dashboard_running(port=port)
    return _j(open_dashboard_window(port=port))


def main() -> int:
    apply_current_process_identity(SERVICE_ID, SERVICE_NAME)
    transport = "stdio"
    if "--http" in sys.argv:
        transport = "streamable-http"
    mcp.run(transport=transport)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
