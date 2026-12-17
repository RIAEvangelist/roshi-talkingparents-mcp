"""Comprehensive automated tests for Roshi's TalkingParents MCP (100% synthetic, zero PII)."""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path

import pytest

from talkingparents_mcp.biff_guard import analyze_biff
from talkingparents_mcp.config import is_forbidden_financial_endpoint
from talkingparents_mcp.crypto import decrypt_json_payload, encrypt_json_payload
from talkingparents_mcp.dashboard import create_dashboard_server
from talkingparents_mcp.importers import import_path
from talkingparents_mcp.pdf_export import export_verified_pdf, verify_export_bundle
from talkingparents_mcp.policy import PolicyLockedError, PolicyViolationError, TalkingParentsPolicy, load_policy, save_policy
from talkingparents_mcp.talkingparents_api import decode_jwt_claims, prepare_or_send_message
from talkingparents_mcp.vault import TalkingParentsVault


@pytest.fixture()
def temp_vault(tmp_path: Path) -> TalkingParentsVault:
    return TalkingParentsVault(
        vault_dir=tmp_path / "vault",
        config_dir=tmp_path / "state",
        exports_dir=tmp_path / "exports",
    )


def test_vault_crud_and_fts5_search(temp_vault: TalkingParentsVault) -> None:
    temp_vault.upsert_account({"account_id": "acct_demo", "display_name": "Parent Alpha", "is_default": True})
    temp_vault.upsert_thread({"thread_id": "t100", "subject": "School Pickup Schedule", "created_by": "Parent Alpha"})
    temp_vault.upsert_message(
        {
            "message_id": "m101",
            "thread_id": "t100",
            "sender_name": "Parent Alpha",
            "sent_at_utc": "2026-05-01T15:00:00Z",
            "viewed_at_utc": "2026-05-01T15:12:00Z",
            "body": "Hi, confirming Friday pickup at 5:00 PM at the library entrance. Thanks!",
        }
    )
    temp_vault.upsert_call(
        {
            "call_id": "c200",
            "call_type": "video",
            "caller_name": "Parent Alpha",
            "callee_name": "Parent Beta",
            "started_at_utc": "2026-05-02T18:00:00Z",
            "duration_seconds": 320,
            "status": "completed",
            "transcript_text": "We confirmed the pediatric dentist appointment for Tuesday morning.",
        }
    )
    temp_vault.upsert_calendar_event(
        {
            "event_id": "ev300",
            "title": "Pediatric Dentist Visit",
            "start_at_utc": "2026-05-05T14:00:00Z",
            "end_at_utc": "2026-05-05T15:00:00Z",
            "description": "Routine cleaning.",
        }
    )
    temp_vault.upsert_payment(
        {
            "payment_id": "pay400",
            "activity_type": "reimbursement",
            "status": "completed",
            "amount": 85.50,
            "payer_name": "Parent Alpha",
            "payee_name": "Parent Beta",
            "memo": "Soccer cleats reimbursement",
            "created_at_utc": "2026-05-03T10:00:00Z",
        }
    )
    temp_vault.upsert_info_card(
        {
            "card_id": "ic500",
            "tab_name": "Medical",
            "title": "Primary Pediatrician",
            "body": "Clinic Phone: 555-0100",
        }
    )
    temp_vault.upsert_journal_entry(
        {
            "journal_id": "j600",
            "title": "Exchange Note",
            "body": "Smooth handoff on time.",
            "entry_date_utc": "2026-05-01T22:30:00Z",
        }
    )

    stats = temp_vault.get_stats()["counts"]
    assert stats["threads"] == 1
    assert stats["messages"] == 1
    assert stats["calls"] == 1
    assert stats["calendar_events"] == 1
    assert stats["payments"] == 1
    assert stats["info_library"] == 1
    assert stats["journal_entries"] == 1

    hits = temp_vault.search("dentist")
    assert len(hits) >= 2
    assert any(h["entity_type"] == "call" for h in hits)
    assert any(h["entity_type"] == "calendar" for h in hits)


def test_biff_guard_scores_calm_vs_hostile() -> None:
    calm = analyze_biff(
        "Hi, thanks for the update. Please confirm if Friday pickup at 5:00 PM at the library works for you.",
        subject="Friday Pickup",
    )
    assert calm["risk_level"] == "low"
    assert calm["biff_score"] >= 80

    hostile = analyze_biff(
        "YOU ALWAYS LIE AND YOU NEVER CARE!! STOP LYING OR SEE YOU IN COURT YOU IDIOT!!",
        subject="Unacceptable",
    )
    assert hostile["risk_level"] == "high"
    assert hostile["biff_score"] < 55
    codes = {f["code"] for f in hostile["flags"]}
    assert "hostile_or_profane_language" in codes
    assert "accusatory_phrasing" in codes


def test_policy_cli_lock_and_financial_guard(temp_vault: TalkingParentsVault) -> None:
    pol = TalkingParentsPolicy(locked=True, read_only_mode=True, ignored_threads=["secret_thread"])
    save_policy(pol, temp_vault.config_dir, allow_unlock_from_cli=True)

    # Agent (non-CLI) cannot unlock or weaken locked policy
    with pytest.raises(PolicyLockedError):
        save_policy(TalkingParentsPolicy(locked=False, read_only_mode=False), temp_vault.config_dir, allow_unlock_from_cli=False)

    loaded = load_policy(temp_vault.config_dir)
    assert loaded.locked is True
    assert loaded.read_only_mode is True
    with pytest.raises(PolicyViolationError):
        loaded.assert_write_allowed("messages")
    with pytest.raises(PolicyViolationError):
        loaded.assert_write_allowed("payments")

    # Financial transfer endpoints are always hard-blocked
    assert is_forbidden_financial_endpoint("/web/api/moneytransfer/createtransfer") is True
    assert is_forbidden_financial_endpoint("/web/api/MoneyTransfer/GetActivityPaged") is False

    # Dry-run send preview succeeds without transmitting; live send blocked by read_only_mode
    preview = prepare_or_send_message(temp_vault, body="Confirming 5 PM pickup.", subject="Pickup", dry_run=True)
    assert preview["status"] == "dry_run_preview"
    with pytest.raises(PolicyViolationError):
        prepare_or_send_message(
            temp_vault,
            body="Confirming 5 PM pickup.",
            subject="Pickup",
            dry_run=False,
            confirm=True,
            acknowledge_unalterable=True,
        )


def test_crypto_roundtrip(tmp_path: Path) -> None:
    secret = {"auth_token": "tok_demo_123", "cookies": [{"name": "refreshToken", "value": "ref_demo_456"}]}
    env = encrypt_json_payload(secret, config_dir=tmp_path)
    assert "tok_demo_123" not in json.dumps(env)
    restored = decrypt_json_payload(env, config_dir=tmp_path)
    assert restored == secret


def test_export_verified_pdf_and_cryptographic_verification(temp_vault: TalkingParentsVault) -> None:
    temp_vault.upsert_thread({"thread_id": "t900", "subject": "Summer Travel Dates"})
    temp_vault.upsert_message(
        {
            "message_id": "m901",
            "thread_id": "t900",
            "sender_name": "Parent One",
            "sent_at_utc": "2026-06-01T12:00:00Z",
            "viewed_at_utc": "2026-06-01T12:15:00Z",
            "body": "Proposed travel itinerary for July 10 through July 17.",
        }
    )
    temp_vault.upsert_payment(
        {
            "payment_id": "p901",
            "activity_type": "request",
            "status": "paid",
            "amount": 120.00,
            "payer_name": "Parent Two",
            "payee_name": "Parent One",
            "memo": "Summer camp deposit",
            "created_at_utc": "2026-06-02T14:00:00Z",
        }
    )

    exp = export_verified_pdf(temp_vault, title="Demo Verified Archive", case_label="DEMO-001")
    assert exp["status"] == "exported"
    assert exp["is_official_tp_record"] is False
    assert Path(exp["pdf_path"]).is_file()
    assert Path(exp["manifest_path"]).is_file()
    assert Path(exp["sha256_sidecar_path"]).is_file()
    assert len(exp["pdf_sha256"]) == 64

    # Verify untouched bundle passes
    ver_ok = verify_export_bundle(exp["bundle_dir"])
    assert ver_ok["verified"] is True
    assert ver_ok["pdf_sha256_match"] is True
    assert ver_ok["chain_root_match"] is True

    # Tampering with PDF immediately invalidates SHA-256 verification
    pdf_p = Path(exp["pdf_path"])
    pdf_p.write_bytes(pdf_p.read_bytes() + b"\n%tampered")
    ver_bad = verify_export_bundle(exp["bundle_dir"])
    assert ver_bad["verified"] is False
    assert ver_bad["pdf_sha256_match"] is False


def test_import_certified_pdf_and_json_and_csv(temp_vault: TalkingParentsVault, tmp_path: Path) -> None:
    # Build a synthetic Certified-style PDF using PyMuPDF
    import pymupdf as fitz

    pdf_file = tmp_path / "Synthetic_Certified_Record.pdf"
    doc = fitz.open()
    page = doc.new_page()
    page.insert_text(
        (50, 60),
        "TalkingParents Unalterable Record\n"
        "Authentication Code: ABCD-1234-EFGH-5678\n"
        "Date Range: 2026-01-01 to 2026-03-01\n\n"
        "Subject: Winter Break Schedule\n"
        "Parent One\n"
        "Sent: 2026-01-02 09:30:00 UTC\n"
        "Viewed: 2026-01-02 09:45:00 UTC\n"
        "Confirming drop-off at noon on January 3.\n",
    )
    doc.save(str(pdf_file))
    doc.close()

    res_pdf = import_path(pdf_file, temp_vault)
    assert res_pdf["status"] == "imported"
    assert res_pdf["is_official_tp_record"] is True
    assert res_pdf["auth_code_16"] == "ABCD-1234-EFGH-5678"
    assert res_pdf["messages_imported"] >= 1

    # Import CSV payments
    csv_file = tmp_path / "payments.csv"
    csv_file.write_text("payment_id,amount,payer_name,payee_name,memo,date\np1,42.25,Parent A,Parent B,School books,2026-02-01\n", encoding="utf-8")
    res_csv = import_path(csv_file, temp_vault)
    assert res_csv["kind"] == "csv_payments"
    assert res_csv["rows_imported"] == 1


def test_dashboard_http_endpoints(temp_vault: TalkingParentsVault) -> None:
    server, port = create_dashboard_server(port=0, vault=temp_vault)
    import threading

    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(f"http://127.0.0.1:{port}/api/v1/health", timeout=5) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            assert data["status"] == "ok"
            assert data["service_id"] == "roshi-talkingparents-mcp"

        with opener.open(f"http://127.0.0.1:{port}/manifest.webmanifest", timeout=5) as resp:
            mf = json.loads(resp.read().decode("utf-8"))
            assert "TalkingParents" in mf["name"]

        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v1/biff",
            data=json.dumps({"body": "Thanks for confirming Friday pickup at 5 PM."}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with opener.open(req, timeout=5) as resp:
            b = json.loads(resp.read().decode("utf-8"))
            assert b["biff"]["risk_level"] == "low"
    finally:
        server.shutdown()
        server.server_close()


def test_jwt_claims_decoder() -> None:
    import base64

    payload = base64.urlsafe_b64encode(json.dumps({"UserID": 12345, "exp": 9999999999}).encode()).decode().rstrip("=")
    claims = decode_jwt_claims(f"hdr.{payload}.sig")
    assert claims["UserID"] == 12345


def test_connect_via_twin_bridge_verifies_valid_tokens_despite_login_input(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import base64
    from talkingparents_mcp import talkingparents_api

    payload = base64.urlsafe_b64encode(json.dumps({"UserID": 99999, "exp": 9999999999}).encode()).decode().rstrip("=")
    valid_jwt = f"hdr.{payload}.sig"

    class FakePage:
        def evaluate(self, _expr: str):
            return {
                "url": "https://app.talkingparents.com/login",
                "hasLoginInput": True,
                "authToken": valid_jwt,
            }

        def wait_for_timeout(self, _ms: int) -> None:
            pass

        def clear_indicator(self) -> None:
            pass

        def close(self) -> None:
            pass

    class FakeClient:
        def __init__(self, **_kw) -> None:
            pass

        def get_cookies(self, **_kw):
            return [{"name": "refreshToken", "value": "ref-abc", "domain": ".talkingparents.com"}]

        def open_context_and_page(self, *_a, **_kw):
            return None, FakePage(), False

    monkeypatch.setattr(
        talkingparents_api,
        "get_twin_bridge_status",
        lambda **_kw: {"server_manager_online": True, "extension_installed": True, "connected": True, "active_session_count": 1},
    )
    monkeypatch.setattr(
        talkingparents_api,
        "ensure_twin_bridge_session",
        lambda *_a, **_kw: {"session_id": "s1", "browser": "chrome", "profile_directory": "Default"},
    )
    monkeypatch.setattr(talkingparents_api, "TwinBridgeClient", FakeClient)
    monkeypatch.setattr(
        talkingparents_api.TalkingParentsClient,
        "get_full_user_info",
        lambda self: {"userID": 99999, "email": "parent@example.test", "firstName": "Parent", "lastName": "Alpha"},
    )

    vault = TalkingParentsVault(vault_dir=tmp_path / "vault", config_dir=tmp_path / "state", exports_dir=tmp_path / "exports")
    res = talkingparents_api.connect_via_twin_bridge(browser_id="chrome", profile_directory="Default", vault=vault)
    assert res["status"] == "connected"
    assert res["session"]["user_id"] == "99999"
    assert res["account"]["email"] == "parent@example.test"


def test_connect_via_twin_bridge_handles_paused_multi_profile_and_needs_login(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from talkingparents_mcp import talkingparents_api
    from talkingparents_mcp.twin_bridge_client import TwinBridgeClient, TwinBridgeInstalledButUnavailableError

    # 1. Paused bridge raises TwinBridgeInstalledButUnavailableError -> structured twin_bridge_paused
    monkeypatch.setattr(
        talkingparents_api,
        "get_twin_bridge_status",
        lambda **_kw: {"server_manager_online": True, "extension_installed": True, "connected": True, "sessions": []},
    )

    def _raise_paused(*_a, **_kw):
        raise TwinBridgeInstalledButUnavailableError("TWiN's Bridge is currently paused in your browser toolbar popup.")

    monkeypatch.setattr(talkingparents_api, "ensure_twin_bridge_session", _raise_paused)
    vault = TalkingParentsVault(vault_dir=tmp_path / "vault", config_dir=tmp_path / "state", exports_dir=tmp_path / "exports")
    res_paused = talkingparents_api.connect_via_twin_bridge(browser_id="chrome", profile_directory="Default", vault=vault)
    assert res_paused["status"] == "twin_bridge_paused"

    # 2. Multi-profile auto-selection prefers the profile holding refreshToken, and rejects unverified empty-token login
    sessions = [
        {"session_id": "s_work", "browser": "chrome", "profile_directory": "Profile 12", "paused": False, "sse_connected": True},
        {"session_id": "s_personal", "browser": "chrome", "profile_directory": "Default", "paused": False, "sse_connected": True},
    ]
    monkeypatch.setattr(
        talkingparents_api,
        "get_twin_bridge_status",
        lambda **_kw: {
            "server_manager_online": True,
            "extension_installed": True,
            "connected": True,
            "active_session_count": 2,
            "sessions": sessions,
        },
    )
    monkeypatch.setattr(talkingparents_api, "ensure_twin_bridge_session", lambda *_a, **_kw: sessions[0])
    monkeypatch.setattr(talkingparents_api, "resolve_profile_for_account", lambda **_kw: {"resolved": False})

    class MultiFakePage:
        def evaluate(self, _expr: str):
            return {"url": "https://app.talkingparents.com/messages", "hasLoginInput": False, "authToken": ""}

        def wait_for_timeout(self, _ms: int) -> None:
            pass

        def clear_indicator(self) -> None:
            pass

        def close(self) -> None:
            pass

    selected_sessions: list[str] = []

    class MultiFakeClient:
        def __init__(self, *, session_id: str = "", **_kw) -> None:
            self.session_id = session_id

        def get_cookies(self, **_kw):
            if self.session_id == "s_personal":
                return [{"name": "refreshToken", "value": "ref-ok", "domain": ".talkingparents.com"}]
            return []

        def list_tabs(self, **_kw):
            return []

        def open_context_and_page(self, *_a, **_kw):
            selected_sessions.append(self.session_id)
            return None, MultiFakePage(), False

    monkeypatch.setattr(talkingparents_api, "TwinBridgeClient", MultiFakeClient)

    def _fail_auth(self):
        raise talkingparents_api.TalkingParentsAuthError("Cannot refresh token without UserID claim")

    monkeypatch.setattr(talkingparents_api.TalkingParentsClient, "get_full_user_info", _fail_auth)
    res_unverified = talkingparents_api.connect_via_twin_bridge(browser_id="chrome", vault=vault)
    assert selected_sessions == ["s_personal"]
    assert res_unverified["status"] == "needs_login"

    # 3. TwinBridgeClient.list_tabs returns [] cleanly on timeout and open_context_and_page retries force_new=True
    calls: list[dict] = []
    tb_client = TwinBridgeClient(mcp_id="roshi-talkingparents-mcp", session_id="s1")

    def _fake_dispatch(action: str, params=None, **_kw):
        calls.append({"action": action, "params": dict(params or {})})
        if action == "tabs.list":
            raise TimeoutError("tabs.list timed out")
        if action == "tabs.ensure" and not (params or {}).get("force_new"):
            raise RuntimeError("tabs.ensure timed out waiting for wedged tab")
        return {"tab": {"id": 42, "url": "https://app.talkingparents.com/messages"}, "opened_new": True}

    monkeypatch.setattr(tb_client, "dispatch", _fake_dispatch)
    assert tb_client.list_tabs(domain="talkingparents.com") == []
    _ctx, page, opened = tb_client.open_context_and_page("https://app.talkingparents.com/messages")
    assert opened is True
    assert page.tab_id == 42
    assert calls[-1]["params"].get("force_new") is True


def test_attachment_missing_and_locked_journal_export_and_ecosystem_routes(
    temp_vault: TalkingParentsVault, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from talkingparents_mcp import roshi_ecosystem
    from talkingparents_mcp.talkingparents_api import TalkingParentsClient

    # Missing attachment path raises cleanly before transmitting
    temp_vault.upsert_account({"account_id": "default", "display_name": "Parent Alpha", "is_default": True})
    talkingparents_api_mod = __import__("talkingparents_mcp.talkingparents_api", fromlist=["save_session_bundle"])
    talkingparents_api_mod.save_session_bundle(
        "default", auth_token="hdr.e30.sig", cookies=[], user_id="101", config_dir=temp_vault.config_dir
    )
    client = TalkingParentsClient(account_id="default", config_dir=temp_vault.config_dir)
    with pytest.raises(FileNotFoundError):
        client.create_message(thread_id="t1", message="Hello", attachment_paths=[str(tmp_path / "does_not_exist.pdf")])

    # Locked exclude_personal_journal_from_exports prevents journal leakage even if requested
    temp_vault.upsert_journal_entry(
        {"journal_id": "j99", "title": "Private Reflection", "body": "Strictly private note", "entry_date_utc": "2026-06-01T00:00:00Z"}
    )
    pol = TalkingParentsPolicy(locked=True, exclude_personal_journal_from_exports=True)
    save_policy(pol, temp_vault.config_dir, allow_unlock_from_cli=True)
    exp = export_verified_pdf(temp_vault, title="Safe Export", include_personal_journal=True)
    assert exp["journal_excluded_by_policy"] is True
    assert exp["counts"]["journal_entries"] == 0

    # Ecosystem HTTP endpoints use real Agent Board (/api/health, /api/messages) & Speech (/notify) paths
    seen: list[tuple[str, str, dict | None]] = []

    def _fake_http(method: str, url: str, payload=None, timeout: float = 0.8):
        seen.append((method, url, payload))
        return {"status": "ok"}

    monkeypatch.setattr(roshi_ecosystem, "_http_json", _fake_http)
    assert roshi_ecosystem.is_agent_board_running() is True
    roshi_ecosystem.post_agent_board_event("Test alert", channel="#twin-updates", subject="Watch")
    roshi_ecosystem.notify_speech("Test speech")
    assert any(u.endswith("/api/health") for _, u, _ in seen)
    assert any(u.endswith("/api/messages") and (p or {}).get("channel_name") == "twin-updates" for _, u, p in seen)
    assert any(u.endswith("/notify") for _, u, _ in seen)


def test_site_and_repo_conformance() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    assert (repo_root / "site" / ".nojekyll").is_file()
    for page_name in ("index.html", "modules.html", "security.html", "tools.html", "setup.html"):
        html_txt = (repo_root / "site" / page_name).read_text(encoding="utf-8")
        assert 'property="og:title"' in html_txt
        assert 'property="og:image"' in html_txt
        assert "https://github.com/RIAEvangelist/roshi-talkingparents-mcp" in html_txt

    ci_txt = (repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "qa" in ci_txt and "dev" in ci_txt and "main" in ci_txt
    pjson = json.loads((repo_root / "plugin.json").read_text(encoding="utf-8"))
    assert pjson["daemon"]["port"] == 8809
    assert pjson["daemon"]["hostname"] == "roshi.talkingparents.local"


def test_cli_doctor_and_install_app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from talkingparents_mcp import cli, roshi_ecosystem

    monkeypatch.setenv("ROSHI_TALKINGPARENTS_HOME", str(tmp_path / "tp_home"))
    monkeypatch.setattr(roshi_ecosystem, "is_server_manager_running", lambda: False)
    monkeypatch.setattr(roshi_ecosystem, "is_environment_running", lambda: False)
    monkeypatch.setattr(roshi_ecosystem, "is_model_manager_running", lambda: False)
    monkeypatch.setattr(roshi_ecosystem, "is_agent_board_running", lambda: False)
    monkeypatch.setattr(roshi_ecosystem, "is_speech_running", lambda: False)
    monkeypatch.setattr(roshi_ecosystem, "is_transcription_running", lambda: False)

    assert cli.main(["hosting", "install-app"]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["installed"] is True
    assert out["canonical_url"] == "https://roshi.talkingparents.local/"

    assert cli.main(["biff", "Confirming Friday pickup at 5:00 PM at school. Thanks!"]) == 0
    biff_out = json.loads(capsys.readouterr().out)
    assert biff_out["risk_level"] == "low"


def test_mcp_server_import_and_tools_registered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import asyncio
    from talkingparents_mcp import roshi_ecosystem, server as tp_server

    monkeypatch.setenv("ROSHI_TALKINGPARENTS_HOME", str(tmp_path / "tp_srv"))
    monkeypatch.setattr(roshi_ecosystem, "is_server_manager_running", lambda: False)
    monkeypatch.setattr(roshi_ecosystem, "is_environment_running", lambda: False)
    monkeypatch.setattr(roshi_ecosystem, "is_model_manager_running", lambda: False)
    monkeypatch.setattr(roshi_ecosystem, "is_agent_board_running", lambda: False)
    monkeypatch.setattr(roshi_ecosystem, "is_speech_running", lambda: False)
    monkeypatch.setattr(roshi_ecosystem, "is_transcription_running", lambda: False)
    monkeypatch.setattr(tp_server, "get_twin_bridge_status", lambda **_kw: {"server_manager_online": False})

    tools = asyncio.run(tp_server.mcp.list_tools())
    names = {t.name for t in tools}
    assert len(names) == 26
    tools_html = (Path(__file__).resolve().parent.parent / "site" / "tools.html").read_text(encoding="utf-8")
    for tool_name in names:
        assert tool_name in tools_html

    biff_res = json.loads(tp_server.review_biff_draft("Confirming pickup at 5:00 PM. Thanks!"))
    assert biff_res["biff"]["risk_level"] == "low"
    doc_res = json.loads(tp_server.talkingparents_doctor())
    assert doc_res["canonical_url"] == "https://roshi.talkingparents.local/"
