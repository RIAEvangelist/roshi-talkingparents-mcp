"""Configuration, unified OS-native TWiN/Roshi storage paths, and TalkingParents safety constants.

Storage Standard (`TWiN/Roshi-MCP`):
  - Windows: `%LOCALAPPDATA%\\TWiN\\Roshi-MCP\\talkingparents\\` (`state/`, `vault/`, `exports/`, `logs/`)
  - macOS:   `~/Library/Application Support/TWiN/Roshi-MCP/talkingparents/`
  - Linux:   `${XDG_DATA_HOME:-~/.local/share}/TWiN/Roshi-MCP/talkingparents/`
  - Shared:  `<root>/shared/` (`auth_preferences.json`, `privacy_patterns.json`, `twin_bridge_auth.json`)
  - Overridable via `TWIN_ROSHI_HOME` or `ROSHI_TALKINGPARENTS_HOME` (and per-dir env overrides).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

from . import CANONICAL_HOSTNAME, DEFAULT_DASHBOARD_PORT

TP_APP_ORIGIN = "https://app.talkingparents.com"
TP_API_ORIGIN = "https://tpapi.talkingparents.com"
TP_LOGIN_URL = "https://app.talkingparents.com/login"
TP_MESSAGES_URL = "https://app.talkingparents.com/messages"
TP_APP_VERSION = os.environ.get("TP_APP_VERSION", "7.0.202612101431")

# Strictly forbidden financial-mutation endpoints — Accountable Payments is 100% read-only!
FORBIDDEN_FINANCIAL_ENDPOINTS: tuple[str, ...] = (
    "/moneytransfer/createtransfer",
    "/moneytransfer/createtransfertowallet",
    "/moneytransfer/createtransferrequest",
    "/moneytransfer/createscheduledpayment",
    "/moneytransfer/createfundingsourceusingplaid",
    "/moneytransfer/removefundingsource",
    "/moneytransfer/updatedefaultdestinationfundingsource",
    "/moneytransfer/updatescheduledpaymentstatus",
    "/moneytransfer/updatetransferrequest",
    "/moneytransfer/verifyfundingsourcemicrodeposit",
    "/payments/createcheckoutsession",
    "/payments/createsubscriptioncheckoutsession",
)


def get_twin_roshi_root() -> Path:
    """Return the unified OS-native TWiN/Roshi-MCP shared storage root."""
    override = os.environ.get("TWIN_ROSHI_HOME", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    if sys.platform == "win32":
        local_app = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return (Path(local_app) / "TWiN" / "Roshi-MCP").resolve()
    if sys.platform == "darwin":
        return (Path.home() / "Library" / "Application Support" / "TWiN" / "Roshi-MCP").resolve()
    xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return (Path(xdg) / "TWiN" / "Roshi-MCP").resolve()


def get_shared_dir() -> Path:
    return get_twin_roshi_root() / "shared"


def get_service_root() -> Path:
    override = os.environ.get("ROSHI_TALKINGPARENTS_HOME", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_twin_roshi_root() / "talkingparents"


def get_default_config_dir() -> Path:
    override = os.environ.get("TALKINGPARENTS_MCP_CONFIG_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "state"


def get_default_vault_dir() -> Path:
    override = os.environ.get("TALKINGPARENTS_MCP_VAULT_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "vault"


def get_default_exports_dir() -> Path:
    override = os.environ.get("TALKINGPARENTS_MCP_EXPORTS_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "exports"


def get_default_logs_dir() -> Path:
    override = os.environ.get("TALKINGPARENTS_MCP_LOGS_DIR", "").strip()
    if override:
        return Path(os.path.expanduser(override)).resolve()
    return get_service_root() / "logs"


DEFAULT_CONFIG_DIR = get_default_config_dir()
DEFAULT_VAULT_DIR = get_default_vault_dir()
DEFAULT_EXPORTS_DIR = get_default_exports_dir()
DEFAULT_LOGS_DIR = get_default_logs_dir()
DEFAULT_PORT = int(os.environ.get("TALKINGPARENTS_MCP_PORT") or DEFAULT_DASHBOARD_PORT)
DEFAULT_HOSTNAME = CANONICAL_HOSTNAME


def ensure_private_dir(path: Path) -> Path:
    """Create directory if needed and tighten permissions on POSIX (0700)."""
    resolved = Path(path).expanduser().resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        try:
            os.chmod(resolved, 0o700)
        except OSError:
            pass
    return resolved


def tighten_file_permissions(path: Path) -> None:
    """Restrict file permissions to owner-only (0600) on POSIX."""
    if os.name != "nt":
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass


def is_forbidden_financial_endpoint(path_or_url: str) -> bool:
    """Return True if a TalkingParents endpoint initiates or modifies money transfers."""
    low = (path_or_url or "").strip().lower()
    return any(tok in low for tok in FORBIDDEN_FINANCIAL_ENDPOINTS)
