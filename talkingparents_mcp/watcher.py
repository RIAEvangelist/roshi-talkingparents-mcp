"""Watch-rule evaluation & new-activity alerts routed to Roshi's Agent Board & Speech MCP."""

from __future__ import annotations

from typing import Any

from .roshi_ecosystem import notify_speech, post_agent_board_event
from .talkingparents_api import TalkingParentsClient, sync_talkingparents_live
from .vault import TalkingParentsVault, utc_now_iso


def evaluate_watch_rules(
    vault: TalkingParentsVault,
    *,
    account_id: str = "default",
    run_live_check: bool = True,
) -> dict[str, Any]:
    """Check badge counts / recent messages against enabled watch rules and emit coalesced alerts."""
    rules = [r for r in vault.list_watch_rules() if int(r.get("enabled") or 0) == 1]
    badge_counts: dict[str, Any] = {}
    sync_result: dict[str, Any] | None = None

    if run_live_check:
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
        matches = []
        for th in recent_threads:
            haystack = f"{th.get('subject', '')} {th.get('last_reply_preview', '')}".lower()
            sender = str(th.get("last_reply_name") or "").lower()
            if kw and kw not in haystack:
                continue
            if sender_f and sender_f not in sender:
                continue
            if int(th.get("is_new") or 0) == 1 or kw or sender_f:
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

    return {
        "status": "checked",
        "rules_evaluated": len(rules),
        "triggered_count": len(triggered),
        "triggered": triggered,
        "badge_counts": badge_counts,
        "sync_summary": (sync_result or {}).get("counts") if sync_result else None,
    }
