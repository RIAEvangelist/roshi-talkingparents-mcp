"""Standalone CLI (`roshi-talkingparents-cli`) for Hermes, OpenClaw, scripts, and CLI policy management."""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

from . import CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, __version__
from .biff_guard import analyze_biff
from .dashboard import serve_dashboard
from .desktop_app import mark_app_install_state, open_dashboard_window
from .hosting import disable_intranet, enable_intranet, get_hosting_status, rotate_token
from .importers import import_path
from .pdf_export import export_verified_pdf, verify_export_bundle
from .policy import load_policy, save_policy
from .process_identity import apply_current_process_identity
from .roshi_ecosystem import get_ecosystem_status
from .talkingparents_api import connect_via_twin_bridge, get_session_health, sync_talkingparents_live
from .vault import TalkingParentsVault
from .watcher import delta_probe_threads, evaluate_watch_rules


def _out(obj: Any) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="roshi-talkingparents-cli",
        description="Roshi's TalkingParents MCP — 100% Local Archive, BIFF Guard, Certified PDF Importer & SHA-256 PDF Studio",
    )
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("doctor", help="Show TalkingParents MCP health, vault counts, session, and ecosystem status")

    p_conn = sub.add_parser("connect", help="Connect to signed-in TalkingParents browser via TWiN's Bridge MV3")
    p_conn.add_argument("--account", default="default")
    p_conn.add_argument("--browser", default="chrome")
    p_conn.add_argument("--profile-directory", default="")

    p_sync = sub.add_parser("sync", help="Sync TalkingParents modules into the local SHA-256 SQLite FTS5 vault")
    p_sync.add_argument("--account", default="default")
    p_sync.add_argument("--modules", default="", help="Comma-separated modules (blank = all 9)")
    p_sync.add_argument("--max-pages", type=int, default=10)
    p_sync.add_argument("--download-attachments", action="store_true")

    p_search = sub.add_parser("search", help="Full-text FTS5 search across the local vault")
    p_search.add_argument("query")
    p_search.add_argument("--limit", type=int, default=30)

    p_imp = sub.add_parser("import", help="Import Official Certified PDF Record, JSON, CSV, ZIP, or folder")
    p_imp.add_argument("path")
    p_imp.add_argument("--account", default="default")

    p_pdf = sub.add_parser("export-pdf", help="Generate a court-ready Local SHA-256 Verified PDF archive bundle")
    p_pdf.add_argument("--title", default="TalkingParents Local Verified Archive")
    p_pdf.add_argument("--case-label", default="")
    p_pdf.add_argument("--date-from", default="")
    p_pdf.add_argument("--date-to", default="")
    p_pdf.add_argument("--include-journal", action="store_true")

    p_ver = sub.add_parser("verify-pdf", help="Verify a Local SHA-256 Verified PDF export bundle")
    p_ver.add_argument("manifest_or_dir")

    p_biff = sub.add_parser("biff", help="Run local BIFF de-escalation analysis on a draft message")
    p_biff.add_argument("message")
    p_biff.add_argument("--subject", default="")

    p_watch = sub.add_parser("watch", help="Check watch rules, run cheap delta probes, and emit coalesced alerts")
    p_watch.add_argument("watch_action", nargs="?", choices=["check", "probe"], default="check")
    p_watch.add_argument("--account", default="default")
    p_watch.add_argument("--offline", action="store_true")
    p_watch.add_argument("--delta-probe", action="store_true")
    p_watch.add_argument("--hot-thread", action="append", dest="hot_threads", default=[])
    p_watch.add_argument("--force-all", action="store_true")

    p_pol = sub.add_parser("policy", help="Inspect, lock, unlock, or toggle read_only_mode on local safety policy")
    p_pol.add_argument("action", choices=["status", "lock", "unlock", "read-only-on", "read-only-off"])

    p_host = sub.add_parser("hosting", help="Manage Local-Only / Intranet Studio daemon")
    p_host.add_argument(
        "action",
        choices=["status", "serve", "start", "enable-intranet", "disable-intranet", "rotate-token", "open-dashboard", "install-app"],
    )
    p_host.add_argument("--port", type=int, default=DEFAULT_DASHBOARD_PORT)
    return p


def main(argv: list[str] | None = None) -> int:
    apply_current_process_identity(SERVICE_ID, SERVICE_NAME)
    args = build_parser().parse_args(argv)
    v = TalkingParentsVault()

    if args.cmd == "doctor":
        _out(
            {
                "service_id": SERVICE_ID,
                "version": __version__,
                "canonical_url": f"{CANONICAL_URL}/",
                "session": get_session_health("default", config_dir=v.config_dir),
                "vault": v.get_stats(),
                "policy": load_policy(v.config_dir).to_dict(),
                "hosting": get_hosting_status(v.config_dir),
                "ecosystem": get_ecosystem_status(),
            }
        )
        return 0

    if args.cmd == "connect":
        _out(
            connect_via_twin_bridge(
                account_id=args.account,
                browser_id=args.browser,
                profile_directory=args.profile_directory,
                vault=v,
            )
        )
        return 0

    if args.cmd == "sync":
        mods = [m.strip() for m in args.modules.split(",") if m.strip()] if args.modules else None
        _out(
            sync_talkingparents_live(
                v,
                account_id=args.account,
                modules=mods,
                max_pages=args.max_pages,
                download_attachments=args.download_attachments,
            )
        )
        return 0

    if args.cmd == "search":
        _out({"query": args.query, "results": v.search(args.query, limit=args.limit)})
        return 0

    if args.cmd == "import":
        _out(import_path(args.path, v, account_id=args.account))
        return 0

    if args.cmd == "export-pdf":
        _out(
            export_verified_pdf(
                v,
                title=args.title,
                case_label=args.case_label,
                date_from=args.date_from,
                date_to=args.date_to,
                include_personal_journal=args.include_journal,
            )
        )
        return 0

    if args.cmd == "verify-pdf":
        _out(verify_export_bundle(args.manifest_or_dir))
        return 0

    if args.cmd == "biff":
        _out(analyze_biff(args.message, subject=args.subject))
        return 0

    if args.cmd == "watch":
        if args.watch_action == "probe":
            res = delta_probe_threads(
                v,
                account_id=args.account,
                run_live_check=not args.offline,
                hot_threads=args.hot_threads or (),
                force_all=bool(args.force_all),
            )
            _out(res)
            return 0 if res.get("status") == "ok" else 1
        _out(
            evaluate_watch_rules(
                v,
                account_id=args.account,
                run_live_check=not args.offline,
                delta_probe=bool(args.delta_probe),
                hot_threads=args.hot_threads or (),
                force_all=bool(args.force_all),
            )
        )
        return 0

    if args.cmd == "policy":
        pol = load_policy(v.config_dir)
        if args.action == "status":
            _out(pol.to_dict())
            return 0
        if args.action == "lock":
            pol.locked = True
            save_policy(pol, v.config_dir, allow_unlock_from_cli=True)
        elif args.action == "unlock":
            pol.locked = False
            save_policy(pol, v.config_dir, allow_unlock_from_cli=True)
        elif args.action == "read-only-on":
            pol.read_only_mode = True
            save_policy(pol, v.config_dir, allow_unlock_from_cli=True)
        elif args.action == "read-only-off":
            pol.read_only_mode = False
            save_policy(pol, v.config_dir, allow_unlock_from_cli=True)
        _out({"status": "updated", "policy": load_policy(v.config_dir).to_dict()})
        return 0

    if args.cmd == "hosting":
        if args.action == "status":
            _out(get_hosting_status(v.config_dir, port=args.port))
            return 0
        if args.action == "enable-intranet":
            _out(enable_intranet(v.config_dir, port=args.port))
            return 0
        if args.action == "disable-intranet":
            _out(disable_intranet(v.config_dir, port=args.port))
            return 0
        if args.action == "rotate-token":
            _out(rotate_token(v.config_dir, port=args.port))
            return 0
        if args.action == "open-dashboard":
            _out(open_dashboard_window(port=args.port))
            return 0
        if args.action == "install-app":
            _out(mark_app_install_state(installed=True, state_dir=v.config_dir))
            return 0
        if args.action in ("serve", "start"):
            serve_dashboard(port=args.port)
            return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
