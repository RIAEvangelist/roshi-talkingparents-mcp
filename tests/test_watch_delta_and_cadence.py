"""Zero-PII unit tests for TalkingParents delta probe, Emissary cadence, and auto_star hooks."""

from __future__ import annotations

import json
from pathlib import Path
from unittest import mock

import pytest

from talkingparents_mcp import cli, roshi_ecosystem as eco, watch_delta as wd
from talkingparents_mcp.policy import TalkingParentsPolicy, save_policy
from talkingparents_mcp.vault import TalkingParentsVault
from talkingparents_mcp.watcher import (
    delete_watch_rule_with_hooks,
    delta_probe_threads,
    toggle_watch_rule_with_hooks,
    upsert_watch_rule_with_hooks,
)


@pytest.fixture()
def temp_vault(tmp_path: Path) -> TalkingParentsVault:
    return TalkingParentsVault(
        vault_dir=tmp_path / "vault",
        config_dir=tmp_path / "state",
        exports_dir=tmp_path / "exports",
    )


class _FakeTPAPI:
    def __init__(self, threads: list[dict], messages_by_thread: dict[str, list[dict]], badges: dict | None = None):
        self.threads = threads
        self.messages_by_thread = messages_by_thread
        self.badges = badges or {"value": {"unreadMessagesCount": 0}}
        self.fetched_threads: list[str] = []

    def get_badge_counts(self) -> dict:
        return dict(self.badges)

    def get_conversations_paged(self, *, page: int = 1, page_size: int = 25, preview_length: int = 200) -> list[dict]:
        return list(self.threads)

    def get_paged_thread(self, thread_id: str, *, page_size: int = 100, most_recent: bool = True) -> list[dict]:
        self.fetched_threads.append(str(thread_id))
        return list(self.messages_by_thread.get(str(thread_id), []))


def test_talkingparents_delta_probe_skips_unchanged_and_respects_policy(temp_vault: TalkingParentsVault) -> None:
    save_policy(TalkingParentsPolicy(ignored_threads=["thr-ignored"]), temp_vault.config_dir)
    snap_path = temp_vault.config_dir / "tp_snaps.json"
    api = _FakeTPAPI(
        threads=[
            {
                "threadID": "thr-1",
                "subject": "Pickup Plan",
                "lastReplyDate": "2026-05-01T15:00:00Z",
                "lastReplyName": "Parent Alpha",
                "lastReplyPreview": "Friday at 5 PM",
                "messageCount": 1,
                "isNew": False,
            },
            {
                "threadID": "thr-2",
                "subject": "Soccer Schedule",
                "lastReplyDate": "2026-05-01T12:00:00Z",
                "lastReplyName": "Parent Beta",
                "lastReplyPreview": "Practice Tuesday",
                "messageCount": 1,
                "isNew": False,
            },
            {
                "threadID": "thr-ignored",
                "subject": "Hidden",
                "lastReplyDate": "2026-05-01T16:00:00Z",
                "lastReplyName": "Other",
                "lastReplyPreview": "Should never be read",
                "messageCount": 1,
                "isNew": True,
            },
        ],
        messages_by_thread={
            "thr-1": [{"itemID": "msg-1", "senderName": "Parent Alpha", "message": "Friday at 5 PM", "createDate": "2026-05-01T15:00:00Z"}],
            "thr-2": [{"itemID": "msg-2", "senderName": "Parent Beta", "message": "Practice Tuesday", "createDate": "2026-05-01T12:00:00Z"}],
            "thr-ignored": [{"itemID": "msg-secret", "senderName": "Other", "message": "Secret", "createDate": "2026-05-01T16:00:00Z"}],
        },
    )

    # Cold run: fetches thr-1 & thr-2, omits thr-ignored
    r1 = delta_probe_threads(temp_vault, api_client=api, snapshot_path=snap_path)
    assert r1["status"] == "ok"
    assert set(r1["checked_items"]) == {"thr-1", "thr-2"}
    assert "thr-ignored" not in r1["checked_items"]
    assert set(api.fetched_threads) == {"thr-1", "thr-2"}
    assert set(r1["unseen_ids"]) == {"msg-1", "msg-2"}

    # Quiet second run: skips BOTH threads completely without calling get_paged_thread
    api.fetched_threads.clear()
    r2 = delta_probe_threads(temp_vault, api_client=api, snapshot_path=snap_path)
    assert r2["checked_items"] == []
    assert set(r2["skipped_items"]) == {"thr-1", "thr-2"}
    assert api.fetched_threads == []
    assert r2["any_changed"] is False
    assert r2["new_activity"] is False

    # Third run: thr-1 gets a new reply -> fetches ONLY thr-1
    api.threads[0] = {
        **api.threads[0],
        "lastReplyDate": "2026-05-01T17:00:00Z",
        "lastReplyPreview": "Confirmed thanks",
        "messageCount": 2,
        "isNew": True,
    }
    api.messages_by_thread["thr-1"].append(
        {"itemID": "msg-3", "senderName": "Parent Beta", "message": "Confirmed thanks", "createDate": "2026-05-01T17:00:00Z"}
    )
    r3 = delta_probe_threads(temp_vault, api_client=api, snapshot_path=snap_path)
    assert r3["checked_items"] == ["thr-1"]
    assert r3["skipped_items"] == ["thr-2"]
    assert api.fetched_threads == ["thr-1"]
    assert r3["unseen_ids"] == ["msg-3"]
    assert r3["any_changed"] is True

    # Offline probe works cleanly from vaulted threads
    r_off = delta_probe_threads(temp_vault, run_live_check=False, snapshot_path=temp_vault.config_dir / "off_snaps.json")
    assert r_off["status"] == "ok"
    assert r_off["mode"] == "offline_vault"
    assert set(r_off["checked_items"]) == {"thr-1", "thr-2"}

    # Unmapped unread badge triggers full_sweep safety fallback
    api.badges = {"value": {"unreadMessagesCount": 2}}
    api.threads[0] = {**api.threads[0], "isNew": False}
    r_fb = delta_probe_threads(temp_vault, api_client=api, snapshot_path=snap_path)
    assert r_fb["delta_plan"]["full_sweep"] is True
    assert r_fb["delta_plan"]["fallback_reason"] == "unmapped_unread"


def test_talkingparents_emissary_registration_and_auto_star(temp_vault: TalkingParentsVault) -> None:
    assert eco.EMISSARY_URL == "https://roshi.emissary.local"
    assert eco.CANONICAL_HOSTNAMES["roshi-emissary-mcp"] == "roshi.emissary.local"
    assert eco._INTERNAL_FALLBACK_PORTS["roshi.emissary.local"] == 8810

    with mock.patch.object(eco, "_http_json", return_value=None):
        off = eco.register_emissary_cadence_channel(channel="talkingparents")
        assert off["registered"] is False
        assert off["opted_out_ok"] is True

    def _fake_http(method, url, payload=None, timeout=0.6):
        if url.endswith("/api/v1/health"):
            return {"status": "ok"}
        if url.endswith("/api/v1/cadence/channel"):
            return {"status": "configured", "channel": "talkingparents", "emancipated_agent": True, "polling_allowed": True}
        return None

    star_state = {"agy-tp": False, "agy-pre": True}

    def _fake_cs(method, payload, **_kwargs):
        cid = payload["conversationId"]
        if method == "GetConversation":
            return {"annotations": {"starred": star_state[cid]}}
        if method == "UpdateConversation":
            star_state[cid] = bool(payload["annotations"]["starred"])
            return {"ok": True}
        return None

    with (
        mock.patch.object(eco, "_http_json", side_effect=_fake_http),
        mock.patch.object(wd, "_call_conversation_service", side_effect=_fake_cs),
    ):
        r1 = upsert_watch_rule_with_hooks(
            temp_vault,
            {"rule_id": "w1", "name": "TP 1", "thread_filter": "thr-1", "enabled": True},
            cadence=True,
            auto_star=True,
            conversation_id="agy-tp",
        )
        assert r1["cadence"]["registered"] is True
        assert r1["cadence"]["probe_command"][2] == "talkingparents_mcp.cli"
        assert r1["cadence"]["probe_command"][-2:] == ["--hot-thread", "thr-1"]
        assert star_state["agy-tp"] is True

        r2 = upsert_watch_rule_with_hooks(
            temp_vault,
            {"rule_id": "w2", "name": "TP 2", "thread_filter": "thr-2", "enabled": True},
            auto_star=True,
            conversation_id="agy-tp",
        )
        assert r2["autoStar"]["wasAlreadyStarred"] is True

        # Disable w1 -> stays starred (shared with w2)
        toggle_watch_rule_with_hooks(temp_vault, "w1", False)
        assert star_state["agy-tp"] is True
        # Re-enable w1 -> re-persists autoStar
        r1_on = toggle_watch_rule_with_hooks(temp_vault, "w1", True)
        assert r1_on["autoStar"]["status"] == "starred"
        # Delete w2, then disable w1 -> unstars
        delete_watch_rule_with_hooks(temp_vault, "w2")
        assert star_state["agy-tp"] is True
        r1_off = toggle_watch_rule_with_hooks(temp_vault, "w1", False)
        assert star_state["agy-tp"] is False
        assert r1_off["autoStar"]["status"] == "unstarred"
        assert r1_off["autoStar"]["autoStarred"] is False

        # Pre-existing star preserved on delete
        upsert_watch_rule_with_hooks(
            temp_vault,
            {"rule_id": "w-pre", "name": "Pre", "enabled": True},
            auto_star=True,
            conversation_id="agy-pre",
        )
        delete_watch_rule_with_hooks(temp_vault, "w-pre")
        assert star_state["agy-pre"] is True


def test_talkingparents_cli_watch_probe_and_legacy_compat(capsys) -> None:
    parser = cli.build_parser()
    legacy = parser.parse_args(["watch", "--offline"])
    assert legacy.cmd == "watch"
    assert legacy.watch_action == "check"
    assert legacy.offline is True

    probe = parser.parse_args(["watch", "probe", "--offline", "--hot-thread", "thr-1", "--force-all"])
    assert probe.cmd == "watch"
    assert probe.watch_action == "probe"
    assert probe.offline is True
    assert probe.hot_threads == ["thr-1"]
    assert probe.force_all is True
