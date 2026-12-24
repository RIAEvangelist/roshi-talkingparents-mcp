"""Watch-rule evaluation, cheap thread watermark delta probing, optional Emissary cadence
registration, and Antigravity conversation auto-star hooks for Roshi's TalkingParents MCP.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Iterable

from .policy import load_policy
from .roshi_ecosystem import notify_speech, post_agent_board_event
from .talkingparents_api import TalkingParentsClient, sync_talkingparents_live
from .vault import TalkingParentsVault, utc_now_iso
from .watch_delta import (
    build_probe_envelope,
    compute_delta_hash,
    default_delta_snapshot_path,
    diff_delta_snapshots,
    load_delta_snapshots,
    maybe_register_emissary_cadence,
    maybe_star_conversation,
    save_delta_snapshots,
    should_unstar_for_rule,
)


def _hot_threads_from_rules(
    vault: TalkingParentsVault, *, extra: Iterable[str] = ()
) -> list[str]:
    ordered: list[str] = []
    seen: set[str] = set()

    def _add(val: str | None) -> None:
        s = str(val or "").strip()
        if s and s.lower() not in seen:
            seen.add(s.lower())
            ordered.append(s)

    for item in extra or ():
        _add(item)
    for r in vault.list_watch_rules():
        if int(r.get("enabled") or 0) != 1:
            continue
        tf = str(r.get("thread_filter") or "").strip()
        if tf and bool(r.get("hot_thread", True)):
            _add(tf)
    return ordered


def upsert_watch_rule_with_hooks(
    vault: TalkingParentsVault,
    rule: dict[str, Any],
    *,
    account_id: str = "default",
    cadence: bool | dict[str, Any] = False,
    auto_star: bool = False,
    conversation_id: str | None = None,
    hot_thread: bool = False,
) -> dict[str, Any]:
    """Create/update a TalkingParents watch rule with optional Emissary cadence & auto_star hooks."""
    payload = dict(rule)
    tf = str(payload.get("thread_filter") or "").strip() or None
    payload["hot_thread"] = bool(hot_thread or bool(tf))

    if cadence:
        payload["cadence"] = maybe_register_emissary_cadence(
            cadence,
            account=account_id,
            thread_id=tf,
            rule_name=str(payload.get("name") or "TalkingParents Watch"),
            channel="talkingparents",
            label_prefix="TalkingParents",
            module_cli="talkingparents_mcp.cli",
            hot_flag="--hot-thread",
        )
    if auto_star:
        s_res = maybe_star_conversation(conversation_id, starred=True)
        payload["autoStar"] = {
            "enabled": True,
            "conversationId": str(s_res.get("conversation_id") or conversation_id or ""),
            "status": str(s_res.get("status") or ""),
            "wasAlreadyStarred": bool(s_res.get("was_already_starred", False)),
            "autoStarred": bool(s_res.get("changed", False)),
        }
    return vault.upsert_watch_rule(payload)


def toggle_watch_rule_with_hooks(
    vault: TalkingParentsVault,
    rule_id: str,
    enabled: bool,
) -> dict[str, Any]:
    """Enable/disable a watch rule with refcounted auto_unstar and re-star persistence."""
    rules = vault.list_watch_rules()
    target = next((r for r in rules if r.get("rule_id") == rule_id), None)
    if target is None:
        raise LookupError(f"Watch rule {rule_id!r} not found.")
    target["enabled"] = 1 if enabled else 0
    unstar_cid = ""
    restar_cid = ""
    if not enabled:
        unstar_cid = should_unstar_for_rule(rules, target, id_key="rule_id")
    else:
        meta = target.get("autoStar") if isinstance(target.get("autoStar"), dict) else {}
        if meta.get("enabled") and meta.get("conversationId"):
            restar_cid = str(meta["conversationId"])
    saved = vault.upsert_watch_rule(target)
    if unstar_cid:
        maybe_star_conversation(unstar_cid, starred=False)
        if isinstance(saved.get("autoStar"), dict):
            saved["autoStar"]["status"] = "unstarred"
            saved["autoStar"]["autoStarred"] = False
            saved = vault.upsert_watch_rule(saved)
    elif restar_cid:
        s_res = maybe_star_conversation(restar_cid, starred=True)
        if isinstance(saved.get("autoStar"), dict) and s_res.get("status") == "starred":
            prior_status = str(saved["autoStar"].get("status") or "")
            if prior_status == "unstarred":
                saved["autoStar"]["wasAlreadyStarred"] = bool(s_res.get("was_already_starred", False))
                saved["autoStar"]["autoStarred"] = bool(s_res.get("changed", False))
            saved["autoStar"]["status"] = "starred"
            saved = vault.upsert_watch_rule(saved)
    return saved


def delete_watch_rule_with_hooks(vault: TalkingParentsVault, rule_id: str) -> dict[str, Any]:
    """Delete a watch rule and unstar the Antigravity conversation only if no other enabled rule shares it."""
    rules = vault.list_watch_rules()
    target = next((r for r in rules if r.get("rule_id") == rule_id), None)
    if target is None:
        return {"deleted": False, "rule_id": rule_id}
    kept = [r for r in rules if r.get("rule_id") != rule_id]
    unstar_cid = should_unstar_for_rule(kept, target, id_key="rule_id")
    deleted = vault.delete_watch_rule(rule_id)
    unstar_res = maybe_star_conversation(unstar_cid, starred=False) if (deleted and unstar_cid) else None
    out: dict[str, Any] = {"deleted": deleted, "rule_id": rule_id}
    if unstar_res is not None:
        out["auto_unstar"] = unstar_res
    return out


def delta_probe_threads(
    vault: TalkingParentsVault,
    *,
    account_id: str = "default",
    run_live_check: bool = True,
    hot_threads: Iterable[str] = (),
    force_all: bool = False,
    max_threads: int = 25,
    snapshot_path: Path | str | None = None,
    api_client: Any | None = None,
) -> dict[str, Any]:
    """Cheap thread-list watermark SHA-256 delta probe.

    Only fetches full thread contents (`get_paged_thread`) for cold, changed, unread, or hot
    threads — skipping unchanged dormant threads while strictly honoring privacy policy.
    """
    t0 = time.monotonic()
    checked_at = utc_now_iso()
    pol = load_policy(vault.config_dir)
    pol.assert_allowed(account_id=account_id)

    eff_hot = _hot_threads_from_rules(vault, extra=hot_threads)
    snap_file = (
        Path(snapshot_path).expanduser()
        if snapshot_path is not None
        else default_delta_snapshot_path(vault.config_dir, account_id)
    )
    prev_snaps = load_delta_snapshots(snap_file)
    badge_counts: dict[str, Any] = {}
    errors: list[dict[str, Any]] = []
    raw_threads: list[dict[str, Any]] = []
    api: Any | None = api_client
    mode = "live" if run_live_check else "offline_vault"

    if run_live_check:
        try:
            if api is None:
                api = TalkingParentsClient(account_id=account_id, config_dir=vault.config_dir)
            try:
                badge_counts = api.get_badge_counts()
            except Exception as exc:
                badge_counts = {"error": str(exc)}
            raw_threads = list(api.get_conversations_paged(page=1, page_size=max_threads) or [])
        except Exception as exc:
            return build_probe_envelope(
                status="error",
                checked_at=checked_at,
                elapsed_seconds=time.monotonic() - t0,
                checked_items=[],
                skipped_items=[],
                changed_items=[],
                unseen_incoming=[],
                unseen_ids=[],
                any_changed=False,
                errors=[{"error": str(exc)}],
                mode=mode,
                hot_threads=eff_hot,
                badge_counts=badge_counts,
                snapshot_path=str(snap_file),
            )
    else:
        raw_threads = vault.list_threads(account_id=account_id, limit=max_threads)

    allowed_threads: list[dict[str, Any]] = []
    descriptors: list[dict[str, Any]] = []
    by_id: dict[str, dict[str, Any]] = {}
    for th in raw_threads:
        tid = str(th.get("threadID") or th.get("threadId") or th.get("thread_id") or "").strip()
        if not tid or pol.is_ignored(account_id=account_id, thread_id=tid):
            continue
        subj = pol.redact_text(str(th.get("subject") or ""))
        last_dt = str(th.get("lastReplyDate") or th.get("last_reply_date_utc") or "")
        last_name = str(th.get("lastReplyName") or th.get("last_reply_name") or "")
        last_preview = pol.redact_text(str(th.get("lastReplyPreview") or th.get("last_reply_preview") or ""))
        msg_count = int(th.get("messageCount") or th.get("message_count") or 0)
        is_new = bool(th.get("isNew") or th.get("is_new"))
        cur_hash = compute_delta_hash(
            {
                "last_reply_date_utc": last_dt,
                "last_reply_name": last_name,
                "last_reply_preview": last_preview,
                "message_count": msg_count,
                "is_new": int(is_new),
            }
        )
        allowed_threads.append(th)
        by_id[tid] = th
        descriptors.append(
            {
                "thread_id": tid,
                "subject": subj,
                "last_reply_date_utc": last_dt,
                "last_reply_name": last_name,
                "last_reply_preview": last_preview,
                "message_count": msg_count,
                "is_new": int(is_new),
                "hash": cur_hash,
            }
        )

    # Unmapped unread safety: if badge count reports unread messages exceeding visible unread threads.
    unmapped_unread = False
    badge_unread = 0
    if isinstance(badge_counts, dict):
        val = badge_counts.get("value") if isinstance(badge_counts.get("value"), dict) else badge_counts
        for k in ("unreadMessagesCount", "messages", "unreadCount"):
            if isinstance(val.get(k), (int, float)):
                badge_unread = int(val[k])
                break
    visible_unread = sum(1 for d in descriptors if d["is_new"])
    if badge_unread > visible_unread:
        unmapped_unread = True

    plan = diff_delta_snapshots(
        prev_snaps,
        descriptors,
        key_field="thread_id",
        hash_field="hash",
        unread_field="is_new",
        hot_ids=eff_hot,
        force_all=force_all,
        unmapped_unread=unmapped_unread,
    )
    to_fetch = list(plan["to_fetch_ids"])
    skipped_ids = list(plan["skipped_ids"])
    changed_ids = list(plan["changed_ids"])

    unseen_incoming: list[dict[str, Any]] = []
    unseen_ids: list[str] = []
    fetched_threads = 0

    for tid in to_fetch:
        th = by_id.get(tid)
        if not th:
            continue
        desc = next((d for d in descriptors if d["thread_id"] == tid), {})
        reasons = plan["reasons_by_id"].get(tid, [])
        if run_live_check and api is not None:
            try:
                th_copy = dict(th)
                th_copy["account_id"] = account_id
                vault.upsert_thread(th_copy)
                existing_msgs = vault.get_thread_messages(tid, limit=500).get("messages") or []
                existing_ids = {str(m.get("message_id") or "") for m in existing_msgs}
                items = list(api.get_paged_thread(tid, page_size=100) or [])
                fetched_threads += 1
                for item in items:
                    item_copy = dict(item)
                    item_copy["account_id"] = account_id
                    item_copy["thread_id"] = tid
                    up = vault.upsert_message(item_copy)
                    mid = str(up.get("message_id") or item_copy.get("itemID") or item_copy.get("itemId") or "")
                    if mid and mid not in existing_ids:
                        unseen_ids.append(mid)
                        unseen_incoming.append(
                            {
                                "thread_id": tid,
                                "thread_label": desc.get("subject") or tid,
                                "message_id": mid,
                                "sender": str(
                                    item_copy.get("senderName")
                                    or item_copy.get("sender_name")
                                    or item_copy.get("name")
                                    or "Unknown"
                                ),
                                "preview": pol.redact_text(
                                    str(item_copy.get("message") or item_copy.get("body") or "")
                                )[:220],
                                "sent_at_utc": str(
                                    item_copy.get("sent_at_utc")
                                    or item_copy.get("entryDateUtc")
                                    or item_copy.get("entryDate")
                                    or item_copy.get("createDate")
                                    or ""
                                ),
                            }
                        )
                    for att in item_copy.get("attachments") or []:
                        if isinstance(att, dict):
                            att_copy = dict(att)
                            att_copy["account_id"] = account_id
                            att_copy["thread_id"] = tid
                            att_copy["message_id"] = mid
                            vault.upsert_attachment(att_copy)
            except Exception as exc:
                errors.append({"thread_id": tid, "error": str(exc)})
        else:
            if ("changed" in reasons or "unread" in reasons) and (desc.get("is_new") or "changed" in reasons):
                unseen_incoming.append(
                    {
                        "thread_id": tid,
                        "thread_label": desc.get("subject") or tid,
                        "message_id": f"thread:{tid}:{desc.get('hash', '')}",
                        "sender": str(desc.get("last_reply_name") or "Unknown"),
                        "preview": str(desc.get("last_reply_preview") or "")[:220],
                        "sent_at_utc": str(desc.get("last_reply_date_utc") or ""),
                    }
                )
                unseen_ids.append(f"thread:{tid}:{desc.get('hash', '')}")

    try:
        save_delta_snapshots(snap_file, plan["next_snapshots"])
    except Exception:
        pass

    return build_probe_envelope(
        status="ok" if (descriptors or not errors) else "error",
        checked_at=checked_at,
        elapsed_seconds=time.monotonic() - t0,
        checked_items=to_fetch,
        skipped_items=skipped_ids,
        changed_items=changed_ids,
        unseen_incoming=unseen_incoming,
        unseen_ids=unseen_ids,
        any_changed=bool(changed_ids),
        new_activity=bool(changed_ids or unseen_incoming or plan["unread_ids"]),
        errors=errors,
        mode=mode,
        hot_threads=eff_hot,
        fetched_threads=fetched_threads,
        badge_counts=badge_counts,
        snapshot_path=str(snap_file),
        delta_plan={
            "full_sweep": plan["full_sweep"],
            "fallback_reason": plan["fallback_reason"],
            "selected_count": len(to_fetch),
            "skipped_count": len(skipped_ids),
            "cold_ids": plan["cold_ids"],
            "unread_ids": plan["unread_ids"],
            "hot_ids": plan["hot_ids"],
        },
    )


def evaluate_watch_rules(
    vault: TalkingParentsVault,
    *,
    account_id: str = "default",
    run_live_check: bool = True,
    delta_probe: bool = False,
    hot_threads: Iterable[str] = (),
    force_all: bool = False,
) -> dict[str, Any]:
    """Check badge counts / recent messages against enabled watch rules and emit coalesced alerts."""
    rules = [r for r in vault.list_watch_rules() if int(r.get("enabled") or 0) == 1]
    badge_counts: dict[str, Any] = {}
    sync_result: dict[str, Any] | None = None
    probe_summary: dict[str, Any] | None = None

    if run_live_check:
        if delta_probe:
            probe_summary = delta_probe_threads(
                vault,
                account_id=account_id,
                run_live_check=True,
                hot_threads=hot_threads,
                force_all=force_all,
            )
            badge_counts = probe_summary.get("badge_counts") or {}
        else:
            try:
                api = TalkingParentsClient(account_id=account_id, config_dir=vault.config_dir)
                badge_counts = api.get_badge_counts()
                sync_result = sync_talkingparents_live(vault, account_id=account_id, modules=["messages"], max_pages=1)
            except Exception as exc:
                badge_counts = {"error": str(exc)}

    recent_threads = vault.list_threads(account_id=account_id, limit=20)
    triggered: list[dict[str, Any]] = []

    for rule in rules:
        kw = str(rule.get("keyword") or "").strip().lower()
        sender_f = str(rule.get("sender_filter") or "").strip().lower()
        thread_f = str(rule.get("thread_filter") or "").strip().lower()
        matches = []
        for th in recent_threads:
            if thread_f and thread_f not in str(th.get("thread_id") or "").lower() and thread_f not in str(th.get("subject") or "").lower():
                continue
            haystack = f"{th.get('subject', '')} {th.get('last_reply_preview', '')}".lower()
            sender = str(th.get("last_reply_name") or "").lower()
            if kw and kw not in haystack:
                continue
            if sender_f and sender_f not in sender:
                continue
            if int(th.get("is_new") or 0) == 1 or kw or sender_f or thread_f:
                matches.append(
                    {
                        "thread_id": th["thread_id"],
                        "subject": th.get("subject", ""),
                        "last_reply_name": th.get("last_reply_name", ""),
                        "last_reply_date_utc": th.get("last_reply_date_utc", ""),
                    }
                )
        if matches:
            summary = f"TalkingParents watch '{rule['name']}' matched {len(matches)} thread(s) (latest: {matches[0]['subject']})."
            speech_res = notify_speech(summary, event_type="alert") if int(rule.get("notify_speech") or 0) else {"sent": False}
            board_res = (
                post_agent_board_event(
                    summary,
                    channel=str(rule.get("board_channel") or "#announcements"),
                    subject=f"TalkingParents: {rule['name']}",
                )
                if int(rule.get("notify_agent_board") or 0)
                else {"posted": False}
            )
            rule["last_triggered_at"] = utc_now_iso()
            vault.upsert_watch_rule(rule)
            triggered.append(
                {
                    "rule_id": rule["rule_id"],
                    "name": rule["name"],
                    "match_count": len(matches),
                    "matches": matches[:5],
                    "speech": speech_res,
                    "agent_board": board_res,
                }
            )

    out: dict[str, Any] = {
        "status": "checked",
        "rules_evaluated": len(rules),
        "triggered_count": len(triggered),
        "triggered": triggered,
        "badge_counts": badge_counts,
        "sync_summary": (sync_result or {}).get("counts") if sync_result else None,
    }
    if probe_summary is not None:
        out["delta_probe"] = {
            "elapsed_seconds": probe_summary.get("elapsed_seconds"),
            "checked_items": probe_summary.get("checked_items"),
            "skipped_items": probe_summary.get("skipped_items"),
            "changed_items": probe_summary.get("changed_items"),
            "any_changed": probe_summary.get("any_changed"),
            "delta_plan": probe_summary.get("delta_plan"),
        }
    return out
