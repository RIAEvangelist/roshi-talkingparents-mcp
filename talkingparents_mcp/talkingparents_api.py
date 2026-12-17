"""TalkingParents Live Connector & REST API Client (`https://tpapi.talkingparents.com/`).

Architecture & Security:
  - **TWiN's Bridge MV3 First**: Connects through Roshi Server Manager's TWiN's Bridge
    extension (`cookies.getAll` + `scripting.action` on `app.talkingparents.com`) — zero
    CDP debug prompts, zero password collection, zero CAPTCHA/MFA bypassing.
  - **DPAPI-Encrypted Local Session**: Stores `authToken` + `.talkingparents.com` cookies
    (`refreshToken`) strictly outside source repos under `<state_dir>/tokens/<account_id>.enc.json`.
  - **Headless Token Refresh**: Automatically refreshes expired JWTs via
    `POST /web/api/Token/Refresh` (`api-version: 2`) using the HttpOnly `refreshToken` cookie,
    so ongoing syncs and watchers run over `httpx` without touching Chrome.
  - **Strict Financial Read-Only Guard**: Refuses any request matching `FORBIDDEN_FINANCIAL_ENDPOINTS`.
  - **Unalterable Send Safety Gate**: `send_message` and `create_conversation` default to
    `dry_run=True` + BIFF de-escalation analysis and require `dry_run=False`, `confirm=True`,
    and `acknowledge_unalterable=True` (and obey CLI-locked `read_only_mode`).
"""

from __future__ import annotations

import base64
import datetime as dt
import json
import uuid
from pathlib import Path
from typing import Any

import httpx

from . import SUPPORTED_MODULES
from .biff_guard import analyze_biff
from .browser_profiles import resolve_profile_for_account
from .config import (
    TP_API_ORIGIN,
    TP_APP_ORIGIN,
    TP_APP_VERSION,
    TP_MESSAGES_URL,
    ensure_private_dir,
    get_default_config_dir,
    is_forbidden_financial_endpoint,
)
from .crypto import read_encrypted_json, write_encrypted_json
from .policy import PolicyViolationError, load_policy
from .roshi_ecosystem import request_local_llm_biff_rewrite
from .twin_bridge_client import (
    TwinBridgeClient,
    TwinBridgeInstalledButUnavailableError,
    TwinBridgeUnavailableError,
    build_httpx_cookies,
    ensure_twin_bridge_session,
    get_twin_bridge_status,
)
from .vault import TalkingParentsVault, utc_now_iso


class TalkingParentsAuthError(RuntimeError):
    """Raised when TalkingParents session is missing, expired, or requires browser login."""


def _token_file(account_id: str = "default", config_dir: Path | None = None) -> Path:
    cfg = ensure_private_dir(Path(config_dir or get_default_config_dir()) / "tokens")
    safe = "".join(ch for ch in (account_id or "default") if ch.isalnum() or ch in ("-", "_")) or "default"
    return cfg / f"{safe}.enc.json"


def decode_jwt_claims(token: str) -> dict[str, Any]:
    """Decode JWT payload claims locally without verifying signature (for UserID & exp inspection)."""
    parts = (token or "").split(".")
    if len(parts) < 2:
        return {}
    payload = parts[1]
    pad = "=" * ((4 - len(payload) % 4) % 4)
    try:
        raw = base64.urlsafe_b64decode((payload + pad).encode("ascii"))
        obj = json.loads(raw.decode("utf-8"))
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def is_jwt_expired(token: str, *, skew_seconds: int = 90) -> bool:
    claims = decode_jwt_claims(token)
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)):
        return False
    return dt.datetime.now(dt.timezone.utc).timestamp() >= (float(exp) - skew_seconds)


def save_session_bundle(
    account_id: str,
    *,
    auth_token: str,
    cookies: list[dict[str, Any]],
    user_id: str = "",
    config_dir: Path | None = None,
) -> dict[str, Any]:
    claims = decode_jwt_claims(auth_token)
    uid = str(user_id or claims.get("UserID") or claims.get("sub") or "")
    payload = {
        "account_id": account_id or "default",
        "user_id": uid,
        "auth_token": auth_token,
        "cookies": cookies,
        "captured_at": utc_now_iso(),
    }
    path = _token_file(account_id, config_dir=config_dir)
    write_encrypted_json(path, payload, config_dir=config_dir)
    return {
        "saved": True,
        "account_id": account_id or "default",
        "user_id": uid,
        "cookie_count": len(cookies),
        "has_auth_token": bool(auth_token),
        "has_refresh_cookie": any(str(c.get("name") or "") == "refreshToken" for c in cookies),
    }


def load_session_bundle(account_id: str = "default", config_dir: Path | None = None) -> dict[str, Any] | None:
    path = _token_file(account_id, config_dir=config_dir)
    if not path.is_file():
        return None
    try:
        return read_encrypted_json(path, config_dir=config_dir)
    except Exception:
        return None


def get_session_health(account_id: str = "default", config_dir: Path | None = None) -> dict[str, Any]:
    sess = load_session_bundle(account_id, config_dir=config_dir)
    if not sess:
        return {
            "connected": False,
            "account_id": account_id or "default",
            "has_auth_token": False,
            "has_refresh_cookie": False,
            "jwt_expired": True,
        }
    tok = str(sess.get("auth_token") or "")
    cookies = list(sess.get("cookies") or [])
    return {
        "connected": bool(tok or any(c.get("name") == "refreshToken" for c in cookies)),
        "account_id": account_id or "default",
        "user_id": str(sess.get("user_id") or ""),
        "has_auth_token": bool(tok),
        "has_refresh_cookie": any(str(c.get("name") or "") == "refreshToken" for c in cookies),
        "jwt_expired": is_jwt_expired(tok) if tok else True,
        "captured_at": str(sess.get("captured_at") or ""),
    }


def _pick_signed_in_bridge_session(
    st: dict[str, Any],
    *,
    browser_id: str,
    profile_directory: str,
    account_hint: str,
    default_session: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]] | None]:
    """When no profile is explicitly pinned and multiple Chrome profiles are active, prefer the one signed into TalkingParents."""
    if profile_directory or account_hint:
        return default_session, None
    bid_low = (browser_id or "").strip().lower()
    candidates = [
        s
        for s in (st.get("sessions") or [])
        if isinstance(s, dict)
        and not s.get("paused")
        and s.get("sse_connected", True)
        and (not bid_low or str(s.get("browser") or "").lower() == bid_low)
    ]
    if len(candidates) <= 1:
        return default_session, None

    # Check candidate profiles with a tight cookie/tab probe so multi-profile Chrome picks the TalkingParents profile cleanly.
    ordered = [default_session] + [s for s in candidates if s.get("session_id") != default_session.get("session_id")]
    tab_match: dict[str, Any] | None = None
    for cand in ordered:
        probe_client = TwinBridgeClient(
            mcp_id="roshi-talkingparents-mcp",
            session_id=str(cand.get("session_id") or ""),
            browser_id=str(cand.get("browser") or browser_id or ""),
            profile_directory=str(cand.get("profile_directory") or ""),
            account_hint=account_hint,
        )
        try:
            cookies = probe_client.get_cookies(
                domains=["talkingparents.com", "app.talkingparents.com", "tpapi.talkingparents.com"],
                timeout=6.0,
            )
            if any(str(c.get("name") or "") == "refreshToken" for c in cookies):
                return cand, cookies
        except Exception:
            pass
        if tab_match is None:
            try:
                tabs = probe_client.list_tabs(domain="talkingparents.com", timeout=5.0)
                if tabs:
                    tab_match = cand
            except Exception:
                pass
    return (tab_match or default_session), None


def connect_via_twin_bridge(
    *,
    account_id: str = "default",
    browser_id: str = "chrome",
    profile_directory: str = "",
    account_hint: str = "",
    vault: TalkingParentsVault | None = None,
) -> dict[str, Any]:
    """Capture TalkingParents session (`refreshToken` cookie + `authToken`) cleanly via TWiN's Bridge MV3."""
    v = vault or TalkingParentsVault()
    resolved_prof = profile_directory
    resolved_browser = browser_id
    if not resolved_prof:
        try:
            resolved = resolve_profile_for_account(
                account_hint=account_hint or account_id,
                profile_directory=None,
                browser_id=browser_id or "chrome",
                mcp_id="roshi-talkingparents-mcp",
            )
            if resolved.get("resolved") and resolved.get("profile_directory"):
                resolved_prof = str(resolved["profile_directory"])
                resolved_browser = str(resolved.get("browser") or browser_id or "chrome")
        except Exception:
            pass

    st = get_twin_bridge_status(
        browser_id=resolved_browser or None,
        profile_directory=resolved_prof or None,
        account_hint=account_hint or None,
        mcp_id="roshi-talkingparents-mcp",
    )
    if not st.get("server_manager_online"):
        return {
            "status": "server_manager_offline",
            "message": "Roshi Server Manager is offline. Start roshi-server-manager-mcp or import Certified PDFs offline.",
        }

    try:
        session = ensure_twin_bridge_session(
            TP_MESSAGES_URL,
            browser_id=resolved_browser or None,
            profile_directory=resolved_prof or None,
            account_hint=account_hint or None,
            mcp_id="roshi-talkingparents-mcp",
            raise_if_installed=True,
        )
    except TwinBridgeInstalledButUnavailableError as exc:
        msg = str(exc)
        status = "twin_bridge_paused" if "paused" in msg.lower() else "twin_bridge_unavailable"
        return {"status": status, "error": msg, "message": msg}

    if not session:
        return {
            "status": "twin_bridge_unavailable",
            "bridge_status": {
                "extension_installed": bool(st.get("extension_installed")),
                "connected": bool(st.get("connected")),
                "active_session_count": int(st.get("active_session_count") or 0),
            },
            "message": (
                "TWiN's Bridge has no active unpaused browser session. "
                "Open Google Chrome with TWiN's Bridge enabled and signed into https://app.talkingparents.com/, "
                "then retry connect_talkingparents_session."
            ),
        }

    session, prefetched_cookies = _pick_signed_in_bridge_session(
        st,
        browser_id=resolved_browser,
        profile_directory=resolved_prof,
        account_hint=account_hint,
        default_session=session,
    )

    client = TwinBridgeClient(
        mcp_id="roshi-talkingparents-mcp",
        session_id=str(session.get("session_id") or ""),
        browser_id=str(session.get("browser") or resolved_browser or ""),
        profile_directory=str(session.get("profile_directory") or resolved_prof or ""),
        account_hint=account_hint,
    )

    page = None
    opened_new = False
    try:
        cookies = (
            prefetched_cookies
            if prefetched_cookies is not None
            else client.get_cookies(
                domains=["talkingparents.com", "app.talkingparents.com", "tpapi.talkingparents.com"],
                timeout=15.0,
            )
        )
        _ctx, page, opened_new = client.open_context_and_page(
            TP_MESSAGES_URL,
            match_prefixes=[TP_APP_ORIGIN, "https://talkingparents.com"],
            activate=False,
            service_name="Roshi TalkingParents MCP",
            status_text="Capturing signed-in session...",
        )
        if opened_new:
            page.wait_for_timeout(3000)

        # Read authToken from localStorage.login without ever logging its value
        ls_info = page.evaluate("""() => {
            try {
                const raw = window.localStorage.getItem('login');
                const parsed = raw ? JSON.parse(raw) : {};
                return {
                    url: window.location.href,
                    hasLoginInput: !!document.querySelector('input[type="password"]'),
                    authToken: typeof parsed.authToken === 'string' ? parsed.authToken : ''
                };
            } catch (e) {
                return { url: window.location.href, hasLoginInput: false, authToken: '' };
            }
        }""") or {}

        auth_token = str(ls_info.get("authToken") or "")
        has_refresh = any(str(c.get("name") or "") == "refreshToken" for c in cookies)
        if not auth_token and not has_refresh:
            return {
                "status": "needs_login",
                "url": str(ls_info.get("url") or TP_APP_ORIGIN),
                "message": (
                    "TalkingParents is open in Chrome but not signed in yet. "
                    "Sign in manually in Chrome at https://app.talkingparents.com/login (including MFA if prompted), "
                    "then retry connect_talkingparents_session."
                ),
            }

        saved = save_session_bundle(
            account_id,
            auth_token=auth_token,
            cookies=cookies,
            config_dir=v.config_dir,
        )
        # Verify with GetFullUserInfo and record account metadata
        api = TalkingParentsClient(account_id=account_id, config_dir=v.config_dir)
        verification_warning = ""
        try:
            profile_info = api.get_full_user_info()
            v.upsert_account(
                {
                    "account_id": account_id,
                    "user_id": str(profile_info.get("userID") or saved.get("user_id") or ""),
                    "email": str(profile_info.get("email") or ""),
                    "display_name": f"{profile_info.get('firstName', '')} {profile_info.get('lastName', '')}".strip() or account_id,
                    "case_id": str(profile_info.get("caseID") or ""),
                    "timezone": str(profile_info.get("timeZoneIdentifier") or ""),
                    "plan_name": str(profile_info.get("subscriptionPlanName") or ""),
                    "browser": str(session.get("browser") or resolved_browser),
                    "profile_directory": str(session.get("profile_directory") or resolved_prof),
                    "is_default": True,
                }
            )
        except TalkingParentsAuthError as exc:
            if ls_info.get("hasLoginInput") or not auth_token:
                try:
                    _token_file(account_id, config_dir=v.config_dir).unlink(missing_ok=True)
                except Exception:
                    pass
                return {
                    "status": "needs_login",
                    "url": str(ls_info.get("url") or TP_APP_ORIGIN),
                    "message": (
                        "TalkingParents session in Chrome has expired and needs sign-in. "
                        "Sign in manually in Chrome at https://app.talkingparents.com/login (including MFA if prompted), "
                        f"then retry connect_talkingparents_session. ({exc})"
                    ),
                }
            verification_warning = f"Session saved; profile verification failed ({exc})"
        except Exception as exc:
            verification_warning = f"Session saved; profile lookup deferred ({exc})"

        result: dict[str, Any] = {
            "status": "connected",
            "transport": "twin_bridge",
            "session": saved,
            "account": v.get_account(account_id),
        }
        if verification_warning:
            result["verification_warning"] = verification_warning
        return result
    except TwinBridgeInstalledButUnavailableError as exc:
        msg = str(exc)
        status = "twin_bridge_paused" if "paused" in msg.lower() else "twin_bridge_unavailable"
        return {"status": status, "error": msg, "message": msg}
    except TwinBridgeUnavailableError as exc:
        return {"status": "twin_bridge_unavailable", "error": str(exc)}
    except TimeoutError as exc:
        return {"status": "twin_bridge_timeout", "error": str(exc)}
    except Exception as exc:
        err = str(exc)
        if "timed out" in err.lower():
            return {"status": "twin_bridge_timeout", "error": err}
        return {"status": "bridge_error", "error": err}
    finally:
        if page is not None:
            try:
                page.clear_indicator()
            except Exception:
                pass
            if opened_new:
                try:
                    page.close()
                except Exception:
                    pass


class TalkingParentsClient:
    """Authenticated HTTP client for `https://tpapi.talkingparents.com/` with headless JWT refresh."""

    def __init__(self, *, account_id: str = "default", config_dir: Path | None = None) -> None:
        self.account_id = account_id or "default"
        self.config_dir = Path(config_dir or get_default_config_dir())
        self._session = load_session_bundle(self.account_id, config_dir=self.config_dir)
        if not self._session:
            raise TalkingParentsAuthError(
                f"No TalkingParents session stored for account '{self.account_id}'. "
                "Call connect_talkingparents_session first."
            )
        self._auth_token: str = str(self._session.get("auth_token") or "")
        self._user_id: str = str(self._session.get("user_id") or decode_jwt_claims(self._auth_token).get("UserID") or "")
        self._cookies: list[dict[str, Any]] = list(self._session.get("cookies") or [])

    def _base_headers(self, extra: dict[str, str] | None = None) -> dict[str, str]:
        h = {
            "Accept": "application/json, text/plain, */*",
            "AID": "Web",
            "App-Version": TP_APP_VERSION,
            "Trace-User": "0",
            "Origin": TP_APP_ORIGIN,
            "Referer": f"{TP_APP_ORIGIN}/",
        }
        if self._auth_token:
            h["Authorization"] = f"Bearer {self._auth_token}"
        if extra:
            h.update(extra)
        return h

    def _httpx_client(self) -> httpx.Client:
        return httpx.Client(
            base_url=TP_API_ORIGIN,
            cookies=build_httpx_cookies(self._cookies),
            timeout=45.0,
            follow_redirects=True,
        )

    def refresh_auth_token(self) -> str:
        """Refresh JWT via `POST /web/api/Token/Refresh` using the HttpOnly `refreshToken` cookie."""
        uid = self._user_id or str(decode_jwt_claims(self._auth_token).get("UserID") or "")
        if not uid:
            raise TalkingParentsAuthError("Cannot refresh token without UserID claim; reconnect via TWiN's Bridge.")
        body: Any = int(uid) if uid.isdigit() else uid
        with self._httpx_client() as client:
            resp = client.post(
                "/web/api/Token/Refresh",
                json=body,
                headers=self._base_headers({"api-version": "2", "Content-Type": "application/json"}),
            )
            if resp.status_code != 200:
                raise TalkingParentsAuthError(
                    f"TalkingParents token refresh failed (HTTP {resp.status_code}). Reconnect via TWiN's Bridge."
                )
            data = resp.json()
            if not data.get("success") or not data.get("authToken"):
                raise TalkingParentsAuthError("TalkingParents refresh response did not return a valid authToken.")
            self._auth_token = str(data["authToken"])
            # Update cookies if server rotated refreshToken
            updated_cookies = list(self._cookies)
            for name, val in resp.cookies.items():
                updated_cookies = [c for c in updated_cookies if c.get("name") != name]
                updated_cookies.append(
                    {"name": name, "value": val, "domain": ".talkingparents.com", "path": "/", "secure": True, "httpOnly": True}
                )
            self._cookies = updated_cookies
            save_session_bundle(
                self.account_id,
                auth_token=self._auth_token,
                cookies=self._cookies,
                user_id=uid,
                config_dir=self.config_dir,
            )
            return self._auth_token

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        data_body: Any = None,
        files: Any = None,
        api_version: str | None = None,
        expect_bytes: bool = False,
    ) -> Any:
        if is_forbidden_financial_endpoint(path):
            raise PolicyViolationError(
                f"Blocked by strict financial read-only guardrail: {path} is forbidden."
            )
        if not self._auth_token or is_jwt_expired(self._auth_token):
            try:
                self.refresh_auth_token()
            except Exception:
                if not self._auth_token:
                    raise

        extra_headers: dict[str, str] = {}
        if api_version:
            extra_headers["api-version"] = str(api_version)
        if json_body is not None:
            extra_headers["Content-Type"] = "application/json"

        for attempt in range(2):
            with self._httpx_client() as client:
                resp = client.request(
                    method.upper(),
                    path,
                    params=params,
                    json=json_body,
                    data=data_body,
                    files=files,
                    headers=self._base_headers(extra_headers),
                )
            if resp.status_code == 401 and attempt == 0:
                self.refresh_auth_token()
                continue
            if resp.status_code >= 400:
                raise RuntimeError(f"TalkingParents API {method.upper()} {path} failed with HTTP {resp.status_code}")
            if expect_bytes:
                return resp.content, dict(resp.headers)
            return resp.json()
        raise TalkingParentsAuthError("TalkingParents API request failed after token refresh retry.")

    # --- Account & Badges ---
    def get_full_user_info(self) -> dict[str, Any]:
        res = self._request("GET", "/api/MyAccount/GetFullUserInfo")
        if isinstance(res, dict) and isinstance(res.get("value"), dict):
            return res["value"]
        return res if isinstance(res, dict) else {}

    def get_badge_counts(self) -> dict[str, Any]:
        res = self._request("GET", "/web/api/Badge/GetBadgeCounts")
        return res if isinstance(res, dict) else {}

    # --- Messages & Threads ---
    def get_conversations_paged(self, *, page: int = 1, page_size: int = 25, preview_length: int = 200) -> list[dict[str, Any]]:
        res = self._request(
            "GET",
            "/web/api/Messaging/GetConversationsPaged",
            params={"PageNumber": page, "PageSize": page_size, "PreviewLength": preview_length},
            api_version="2",
        )
        if isinstance(res, dict) and isinstance(res.get("value"), list):
            return res["value"]
        return []

    def get_paged_thread(self, thread_id: str, *, page_size: int = 100, most_recent: bool = True) -> list[dict[str, Any]]:
        res = self._request(
            "GET",
            "/web/api/Conversations/GetPagedThread",
            params={
                "ThreadID": thread_id,
                "MostRecent": "true" if most_recent else "false",
                "PageSize": page_size,
                "CheckForNew": "true",
                "IncludeCallEvents": "true",
            },
        )
        if isinstance(res, dict):
            val = res.get("value")
            if isinstance(val, list):
                return val
            if isinstance(val, dict) and isinstance(val.get("threadItems"), list):
                return val["threadItems"]
        return []

    def create_message(
        self,
        *,
        thread_id: str,
        message: str,
        attachment_paths: list[str] | None = None,
    ) -> dict[str, Any]:
        req_id = str(uuid.uuid4())
        form_data = {"ThreadId": str(thread_id), "Message": message, "RequestId": req_id}
        files_payload = []
        open_handles = []
        try:
            for p_str in attachment_paths or []:
                p = Path(p_str).expanduser().resolve()
                if not p.is_file():
                    raise FileNotFoundError(f"Attachment not found: {p}")
                fh = p.open("rb")
                open_handles.append(fh)
                files_payload.append(("Files", (p.name, fh)))
            res = self._request(
                "POST",
                "/web/api/Messaging/CreateMessage",
                data_body=form_data,
                files=files_payload or None,
                api_version="2",
            )
            return res if isinstance(res, dict) else {"success": True, "raw": res}
        finally:
            for fh in open_handles:
                try:
                    fh.close()
                except Exception:
                    pass

    def create_conversation(
        self,
        *,
        subject: str,
        message: str,
        attachment_paths: list[str] | None = None,
    ) -> dict[str, Any]:
        req_id = str(uuid.uuid4())
        form_data = {"Subject": subject, "Message": message, "requestId": req_id}
        files_payload = []
        open_handles = []
        try:
            for p_str in attachment_paths or []:
                p = Path(p_str).expanduser().resolve()
                if not p.is_file():
                    raise FileNotFoundError(f"Attachment not found: {p}")
                fh = p.open("rb")
                open_handles.append(fh)
                files_payload.append(("Files", (p.name, fh)))
            res = self._request(
                "POST",
                "/web/api/Messaging/CreateConversation",
                data_body=form_data,
                files=files_payload or None,
                api_version="3",
            )
            return res if isinstance(res, dict) else {"success": True, "raw": res}
        finally:
            for fh in open_handles:
                try:
                    fh.close()
                except Exception:
                    pass

    # --- Attachments ---
    def get_attachments_by_case(self, *, page: int = 1, search_term: str = "") -> list[dict[str, Any]]:
        res = self._request(
            "GET",
            "/web/api/Attachment/GetAttachmentsByCase",
            params={"page": page, "searchTerm": search_term},
        )
        if isinstance(res, dict) and isinstance(res.get("value"), list):
            return res["value"]
        return []

    def download_attachment(self, *, item_id: str, thread_id: str, is_from_library: bool = False) -> tuple[bytes, dict[str, Any]]:
        return self._request(
            "GET",
            "/web/api/Attachment/GetAttachmentForDownload",
            params={
                "SpecifyFileName": "true",
                "ItemID": item_id,
                "ThreadID": thread_id,
                "IsFromLibrary": "true" if is_from_library else "false",
            },
            expect_bytes=True,
        )

    # --- Accountable Calling ---
    def get_call_logs(self) -> list[dict[str, Any]]:
        for path in ("/mobile/api/calllog/getcalllog", "/mobile/api/calling/getcalls"):
            try:
                res = self._request("GET", path)
                if isinstance(res, dict) and isinstance(res.get("value"), list):
                    return res["value"]
                if isinstance(res, list):
                    return res
            except Exception:
                continue
        return []

    def get_call_transcript_segments(self, call_id: str) -> list[dict[str, Any]]:
        try:
            res = self._request("GET", "/mobile/api/calllog/gettranscriptsegments", params={"callLogId": call_id})
            if isinstance(res, dict) and isinstance(res.get("value"), list):
                return res["value"]
            if isinstance(res, list):
                return res
        except Exception:
            pass
        return []

    # --- Shared Calendar ---
    def get_calendar_entries(self, *, start_utc: str, end_utc: str) -> list[dict[str, Any]]:
        res = self._request(
            "GET",
            "/web/api/Calendar/GetEntries",
            params={"StartTimeInUtc": start_utc, "EndTimeInUtc": end_utc},
        )
        if isinstance(res, dict) and isinstance(res.get("value"), list):
            return res["value"]
        if isinstance(res, list):
            return res
        return []

    def create_calendar_entry(self, entry: dict[str, Any]) -> dict[str, Any]:
        res = self._request("POST", "/web/api/Calendar/CreateEntry", json_body=entry)
        return res if isinstance(res, dict) else {"success": True, "raw": res}

    # --- Accountable Payments (STRICTLY READ-ONLY) ---
    def get_payments_paged(self, *, page: int = 1, page_size: int = 50) -> list[dict[str, Any]]:
        res = self._request(
            "GET",
            "/web/api/MoneyTransfer/GetActivityPaged",
            params={"PageNumber": page, "PageSize": page_size, "SortDescending": "true"},
        )
        if isinstance(res, dict) and isinstance(res.get("value"), list):
            return res["value"]
        return []

    # --- Info Library ---
    def get_info_library_tabs(self) -> list[dict[str, Any]]:
        res = self._request("GET", "/web/api/infolibrary/gettabs")
        if isinstance(res, dict) and isinstance(res.get("value"), list):
            return res["value"]
        return res if isinstance(res, list) else []

    # --- Personal Journal ---
    def get_journal_entries(self) -> list[dict[str, Any]]:
        res = self._request("GET", "/web/api/journal")
        if isinstance(res, dict) and isinstance(res.get("value"), list):
            return res["value"]
        return res if isinstance(res, list) else []

    def create_journal_entry(self, entry: dict[str, Any]) -> dict[str, Any]:
        res = self._request("POST", "/web/api/journal", json_body=entry)
        return res if isinstance(res, dict) else {"success": True, "raw": res}

    # --- Vault Files ---
    def get_vault_items(self) -> list[dict[str, Any]]:
        res = self._request("GET", "/mobile/api/vault")
        if isinstance(res, dict) and isinstance(res.get("value"), list):
            return res["value"]
        return res if isinstance(res, list) else []

    # --- Official Records ---
    def get_record_eligibility(self) -> dict[str, Any]:
        res = self._request("GET", "/api/records/getuserfreerecordeligibility")
        if isinstance(res, dict) and isinstance(res.get("value"), dict):
            return res["value"]
        return res if isinstance(res, dict) else {}


def sync_talkingparents_live(
    vault: TalkingParentsVault,
    *,
    account_id: str = "default",
    modules: list[str] | None = None,
    max_pages: int = 10,
    download_attachments: bool = False,
    calendar_days_back: int = 180,
    calendar_days_ahead: int = 180,
) -> dict[str, Any]:
    """Incremental or full live sync across any subset of the 9 TalkingParents modules into SQLite FTS5."""
    started_at = utc_now_iso()
    pol = load_policy(vault.config_dir)
    pol.assert_allowed(account_id=account_id)
    chosen = [m.strip().lower() for m in (modules or list(SUPPORTED_MODULES)) if m.strip().lower() in SUPPORTED_MODULES]
    if not chosen:
        chosen = list(SUPPORTED_MODULES)

    api = TalkingParentsClient(account_id=account_id, config_dir=vault.config_dir)
    counts: dict[str, int] = {m: 0 for m in chosen}
    errors: dict[str, str] = {}

    if "messages" in chosen:
        try:
            for page_num in range(1, max(1, int(max_pages)) + 1):
                threads = api.get_conversations_paged(page=page_num, page_size=25)
                if not threads:
                    break
                for th in threads:
                    tid = str(th.get("threadID") or th.get("threadId") or "")
                    if not tid or pol.is_ignored(account_id=account_id, thread_id=tid):
                        continue
                    th["account_id"] = account_id
                    vault.upsert_thread(th)
                    counts["messages"] += 1
                    items = api.get_paged_thread(tid, page_size=100)
                    for item in items:
                        item["account_id"] = account_id
                        item["thread_id"] = tid
                        vault.upsert_message(item)
                        for att in item.get("attachments") or []:
                            if isinstance(att, dict):
                                att["account_id"] = account_id
                                att["thread_id"] = tid
                                att["message_id"] = str(item.get("itemID") or item.get("itemId") or "")
                                vault.upsert_attachment(att)
                if len(threads) < 25:
                    break
        except Exception as exc:
            errors["messages"] = str(exc)

    if "attachments" in chosen:
        try:
            for page_num in range(1, min(int(max_pages), 5) + 1):
                atts = api.get_attachments_by_case(page=page_num)
                if not atts:
                    break
                for att in atts:
                    att["account_id"] = account_id
                    if download_attachments and att.get("itemID") and att.get("threadID"):
                        try:
                            raw_bytes, _hdrs = api.download_attachment(
                                item_id=str(att["itemID"]), thread_id=str(att["threadID"])
                            )
                            stored = vault.store_blob(raw_bytes, category="attachments", filename=str(att.get("fileName") or f"att_{att['itemID']}.bin"))
                            att.update(stored)
                        except Exception:
                            pass
                    vault.upsert_attachment(att)
                    counts["attachments"] += 1
        except Exception as exc:
            errors["attachments"] = str(exc)

    if "calling" in chosen:
        try:
            calls = api.get_call_logs()
            for c in calls:
                cid = str(c.get("id") or c.get("callLogId") or c.get("callId") or "")
                transcript_text = str(c.get("transcript") or "")
                if cid and not transcript_text:
                    segs = api.get_call_transcript_segments(cid)
                    if segs:
                        transcript_text = "\n".join(
                            f"{s.get('speaker', 'Speaker')}: {s.get('text', '')}".strip() for s in segs if isinstance(s, dict)
                        )
                vault.upsert_call(
                    {
                        "call_id": cid,
                        "account_id": account_id,
                        "call_type": str(c.get("callType") or c.get("type") or "audio"),
                        "direction": str(c.get("direction") or ""),
                        "caller_name": str(c.get("callerName") or c.get("initiatorName") or ""),
                        "callee_name": str(c.get("calleeName") or c.get("recipientName") or ""),
                        "started_at_utc": str(c.get("startTimeUtc") or c.get("startedAt") or c.get("createDate") or ""),
                        "ended_at_utc": str(c.get("endTimeUtc") or c.get("endedAt") or ""),
                        "duration_seconds": int(c.get("durationSeconds") or c.get("duration") or 0),
                        "status": str(c.get("status") or ""),
                        "has_recording": bool(c.get("hasRecording") or c.get("recordingUrl")),
                        "transcript_text": transcript_text,
                        "transcript_source": "talkingparents_native" if transcript_text else "",
                        "raw": c,
                    }
                )
                counts["calling"] += 1
        except Exception as exc:
            errors["calling"] = str(exc)

    if "calendar" in chosen:
        try:
            now_dt = dt.datetime.now(dt.timezone.utc)
            start_iso = (now_dt - dt.timedelta(days=int(calendar_days_back))).isoformat()
            end_iso = (now_dt + dt.timedelta(days=int(calendar_days_ahead))).isoformat()
            events = api.get_calendar_entries(start_utc=start_iso, end_utc=end_iso)
            for ev in events:
                vault.upsert_calendar_event(
                    {
                        "event_id": str(ev.get("itemId") or ev.get("id") or ""),
                        "account_id": account_id,
                        "title": str(ev.get("title") or ev.get("subject") or ""),
                        "description": str(ev.get("description") or ev.get("notes") or ""),
                        "location": str(ev.get("location") or ""),
                        "category": str(ev.get("category") or ""),
                        "color": str(ev.get("color") or ""),
                        "start_at_utc": str(ev.get("startTimeUtc") or ev.get("startDate") or ""),
                        "end_at_utc": str(ev.get("endTimeUtc") or ev.get("endDate") or ""),
                        "all_day": bool(ev.get("isAllDay") or ev.get("allDay")),
                        "is_recurring": bool(ev.get("isRecurring") or ev.get("recurrenceRule")),
                        "recurrence_rule": str(ev.get("recurrenceRule") or ""),
                        "created_by": str(ev.get("createdByName") or ev.get("createdBy") or ""),
                        "status": str(ev.get("status") or "active"),
                        "raw": ev,
                    }
                )
                counts["calendar"] += 1
        except Exception as exc:
            errors["calendar"] = str(exc)

    if "payments" in chosen:
        try:
            for page_num in range(1, min(int(max_pages), 5) + 1):
                items = api.get_payments_paged(page=page_num, page_size=50)
                if not items:
                    break
                for p in items:
                    vault.upsert_payment(
                        {
                            "payment_id": str(p.get("id") or p.get("activityId") or p.get("transferId") or ""),
                            "account_id": account_id,
                            "activity_type": str(p.get("activityType") or p.get("type") or "payment"),
                            "status": str(p.get("status") or ""),
                            "amount": p.get("amount") or p.get("totalAmount") or 0,
                            "payer_name": str(p.get("senderName") or p.get("payerName") or ""),
                            "payee_name": str(p.get("recipientName") or p.get("payeeName") or ""),
                            "category": str(p.get("category") or ""),
                            "memo": str(p.get("memo") or p.get("description") or p.get("note") or ""),
                            "created_at_utc": str(p.get("createdDate") or p.get("createdAtUtc") or ""),
                            "completed_at_utc": str(p.get("completedDate") or ""),
                            "raw": p,
                        }
                    )
                    counts["payments"] += 1
                if len(items) < 50:
                    break
        except Exception as exc:
            errors["payments"] = str(exc)

    if "info_library" in chosen:
        try:
            tabs = api.get_info_library_tabs()
            for tab in tabs:
                tab_name = str(tab.get("name") or tab.get("title") or "General")
                cards = tab.get("cards") or tab.get("items") or [tab]
                for card in cards:
                    if not isinstance(card, dict):
                        continue
                    vault.upsert_info_card(
                        {
                            "card_id": str(card.get("id") or card.get("cardId") or card.get("tabId") or ""),
                            "account_id": account_id,
                            "tab_name": tab_name,
                            "title": str(card.get("title") or card.get("name") or tab_name),
                            "body": str(card.get("content") or card.get("body") or card.get("notes") or ""),
                            "updated_by": str(card.get("updatedByName") or ""),
                            "updated_at_utc": str(card.get("updatedDate") or card.get("modifiedDate") or ""),
                            "raw": card,
                        }
                    )
                    counts["info_library"] += 1
        except Exception as exc:
            errors["info_library"] = str(exc)

    if "journal" in chosen:
        try:
            entries = api.get_journal_entries()
            for j in entries:
                if not isinstance(j, dict):
                    continue
                vault.upsert_journal_entry(
                    {
                        "journal_id": str(j.get("id") or j.get("journalEntryId") or ""),
                        "account_id": account_id,
                        "title": str(j.get("title") or j.get("subject") or "Journal Entry"),
                        "body": str(j.get("body") or j.get("content") or j.get("text") or ""),
                        "entry_date_utc": str(j.get("entryDateUtc") or j.get("entryDate") or j.get("createdDate") or ""),
                        "raw": j,
                    }
                )
                counts["journal"] += 1
        except Exception as exc:
            errors["journal"] = str(exc)

    if "vault" in chosen:
        try:
            vitems = api.get_vault_items()
            for vi in vitems:
                if not isinstance(vi, dict):
                    continue
                vi["account_id"] = account_id
                vault.upsert_vault_file(vi)
                counts["vault"] += 1
        except Exception as exc:
            errors["vault"] = str(exc)

    if "records" in chosen:
        try:
            elig = api.get_record_eligibility()
            counts["records"] = 1 if elig else 0
        except Exception as exc:
            errors["records"] = str(exc)

    status = "completed" if not errors else ("partial" if any(counts.values()) else "error")
    run = vault.record_sync_run(
        account_id=account_id,
        modules=chosen,
        status=status,
        counts=counts,
        error_text=json.dumps(errors) if errors else "",
        started_at=started_at,
    )
    return {"status": status, "run": run, "counts": counts, "errors": errors}


def prepare_or_send_message(
    vault: TalkingParentsVault,
    *,
    body: str,
    thread_id: str = "",
    subject: str = "",
    account_id: str = "default",
    attachment_paths: list[str] | None = None,
    dry_run: bool = True,
    confirm: bool = False,
    acknowledge_unalterable: bool = False,
    use_local_llm_rewrite: bool = False,
) -> dict[str, Any]:
    """Dry-run-first, BIFF-screened composer & live sender for TalkingParents messages/threads."""
    pol = load_policy(vault.config_dir)
    if thread_id:
        pol.assert_allowed(account_id=account_id, thread_id=thread_id)

    biff = analyze_biff(body, subject=subject, max_chars=pol.max_message_chars)
    llm_suggestion = None
    if use_local_llm_rewrite:
        llm_suggestion = request_local_llm_biff_rewrite(body, context=subject)

    action_kind = "reply_to_thread" if thread_id else "create_conversation"
    if not thread_id and not (subject or "").strip():
        return {
            "status": "validation_error",
            "error": "Either thread_id (to reply) or subject (to start a new thread) is required.",
            "biff": biff,
        }

    # Always save/update local draft for safe review
    draft = vault.save_draft(
        body=body,
        subject=subject,
        thread_id=thread_id,
        account_id=account_id,
        attachments=attachment_paths,
        biff_result=biff,
    )

    if dry_run or not confirm or not acknowledge_unalterable:
        return {
            "status": "dry_run_preview",
            "action": action_kind,
            "draft_id": draft["draft_id"],
            "thread_id": thread_id,
            "subject": subject,
            "body": body,
            "attachments": list(attachment_paths or []),
            "biff": biff,
            "local_llm_rewrite": llm_suggestion,
            "read_only_mode": pol.read_only_mode,
            "how_to_send": (
                "TalkingParents messages are PERMANENTLY UNALTERABLE once sent. "
                "To transmit after user approval, call again with dry_run=False, confirm=True, "
                "and acknowledge_unalterable=True."
            ),
        }

    # Live send gates
    pol.assert_write_allowed("messages")
    if pol.block_high_conflict_sends and biff["risk_level"] == "high":
        raise PolicyViolationError(
            "Blocked by local policy (`block_high_conflict_sends=True`): "
            f"BIFF risk_level is HIGH (score {biff['biff_score']}/100). Revise message tone before sending."
        )

    api = TalkingParentsClient(account_id=account_id, config_dir=vault.config_dir)
    if thread_id:
        resp = api.create_message(thread_id=thread_id, message=body, attachment_paths=attachment_paths)
    else:
        resp = api.create_conversation(subject=subject, message=body, attachment_paths=attachment_paths)

    vault.mark_draft_status(draft["draft_id"], "sent")
    return {
        "status": "sent",
        "action": action_kind,
        "draft_id": draft["draft_id"],
        "thread_id": thread_id or str(resp.get("threadID") or ""),
        "biff": biff,
        "api_response": resp,
    }
