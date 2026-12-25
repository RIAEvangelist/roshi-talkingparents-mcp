"""Roshi's TalkingParents Studio Dashboard (`https://roshi.talkingparents.local/`, port 8809).

Features:
  - Resizable & independently collapsible 3-column Studio layout (left rail + workspace + right inspector)
  - Theater Mode (`T`) & Immersive Fullscreen Mode (`F`)
  - Animated Zen Mokugyo & Mallet loader (`/assets/mokugyo.png` + `/assets/mokugyo-mallet.png`)
  - All 9 TalkingParents surfaces + BIFF Draft Composer + Local SHA-256 PDF Builder + Importer
  - Local-Only default + Opt-In Intranet (LAN) offline QR pairing via `lan_share.py`
  - Auto-registers with `roshi-server-manager-mcp` (`auto_start=False`)
  - PWA manifest (`/manifest.webmanifest`) + passthrough `/sw.js` + origin-guarded Install App modal
"""

from __future__ import annotations

import json
import mimetypes
import socket
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from . import CANONICAL_HOSTNAME, CANONICAL_URL, DEFAULT_DASHBOARD_PORT, SERVICE_ID, SERVICE_NAME, __version__
from .biff_guard import analyze_biff
from .desktop_app import (
    SERVICE_WORKER_JS,
    build_web_manifest,
    get_app_install_status,
    mark_app_install_state,
    open_dashboard_window,
)
from .hosting import (
    disable_intranet,
    enable_intranet,
    get_hosting_status,
    is_loopback_request,
    load_hosting_config,
    rotate_token,
    verify_bearer_token,
)
from .importers import import_path
from .lan_share import bind_http_server_with_fallback, wrap_handler_with_lan_share
from .pdf_export import export_verified_pdf, verify_export_bundle
from .policy import PolicyLockedError, load_policy, save_policy
from .roshi_ecosystem import get_ecosystem_status, register_with_server_manager
from .talkingparents_api import (
    connect_via_twin_bridge,
    get_session_health,
    prepare_or_send_message,
    sync_talkingparents_live,
)
from .twin_bridge_client import get_twin_bridge_status
from .vault import TalkingParentsVault
from .watcher import evaluate_watch_rules

ASSETS_DIR = Path(__file__).resolve().parent.parent / "assets"

DASHBOARD_HTML = r"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="theme-color" content="#08101c" />
  <link rel="manifest" href="/manifest.webmanifest" />
  <link rel="icon" type="image/png" href="/assets/logo.png" />
  <title>Roshi's TalkingParents Studio</title>
  <style>
    :root {
      --bg: #08101c;
      --bg-panel: #0d1729;
      --bg-card: #122038;
      --bg-hover: #182a47;
      --border: rgba(212, 168, 83, 0.22);
      --border-soft: rgba(148, 163, 184, 0.16);
      --gold: #d4a853;
      --gold-bright: #f2cc7c;
      --cyan: #38bdf8;
      --emerald: #34d399;
      --rose: #fb7185;
      --amber: #f59e0b;
      --text: #e2e8f0;
      --muted: #94a3b8;
      --left-w: 248px;
      --right-w: 340px;
    }
    * { box-sizing: border-box; }
    html, body {
      margin: 0; padding: 0; height: 100vh; overflow: hidden; max-inline-size: 100%; overflow-x: hidden;
      background: var(--bg); color: var(--text);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
      font-size: 13.5px;
    }
    .sr-only {
      position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px;
      overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0;
    }
    .skip-link {
      position: absolute; inset-inline-start: 12px; top: -120px; z-index: 9999;
      background: var(--gold-bright); color: #08101c; padding: 8px 14px; border-radius: 8px;
      font-weight: 700; font-size: 12.5px; text-decoration: none;
    }
    .skip-link:focus { top: 10px; }
    :focus-visible { outline: 2px solid var(--cyan); outline-offset: 2px; }
    .nav-item {
      width: 100%; text-align: start; background: transparent; font-family: inherit;
      border: 1px solid transparent; color: var(--text);
    }
    body.theater .left-rail, body.theater .right-rail, body.theater .splitter { display: none !important; }
    .app-shell { display: flex; flex-direction: column; height: 100vh; }
    .topbar {
      height: 54px; flex: 0 0 54px;
      display: flex; align-items: center; justify-content: space-between; gap: 12px;
      padding: 0 14px; background: #060c16; border-bottom: 1px solid var(--border);
    }
    .brand { display: flex; align-items: center; gap: 10px; min-width: 0; }
    .brand img { width: 32px; height: 32px; object-fit: contain; }
    .brand-title { font-weight: 700; color: var(--gold-bright); letter-spacing: 0.2px; white-space: nowrap; }
    .brand-sub { font-size: 11px; color: var(--muted); white-space: nowrap; }
    .search-wrap { flex: 1; max-width: 460px; display: flex; gap: 6px; }
    .search-wrap input {
      width: 100%; background: var(--bg-panel); color: var(--text);
      border: 1px solid var(--border-soft); border-radius: 8px; padding: 7px 10px; outline: none;
    }
    .search-wrap input:focus { border-color: var(--cyan); }
    .top-actions { display: flex; align-items: center; gap: 6px; flex-wrap: nowrap; }
    .btn {
      background: var(--bg-card); color: var(--text); border: 1px solid var(--border-soft);
      border-radius: 7px; padding: 6px 10px; cursor: pointer; font-size: 12px; font-weight: 600;
      transition: all 0.14s ease; white-space: nowrap;
    }
    .btn:hover { background: var(--bg-hover); border-color: var(--gold); }
    .btn-gold { background: linear-gradient(135deg, #c6963d, #e5be6a); color: #08101c; border-color: #f2cc7c; }
    .btn-gold:hover { filter: brightness(1.06); }
    .btn-cyan { border-color: rgba(56, 189, 248, 0.5); color: var(--cyan); }
    .btn-danger { border-color: rgba(251, 113, 133, 0.5); color: var(--rose); }
    .pill {
      display: inline-flex; align-items: center; gap: 5px;
      font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 999px;
      border: 1px solid var(--border-soft); background: var(--bg-panel); color: var(--muted);
    }
    .pill.ok { color: var(--emerald); border-color: rgba(52, 211, 153, 0.4); }
    .pill.warn { color: var(--amber); border-color: rgba(245, 158, 11, 0.4); }
    .pill.high { color: var(--rose); border-color: rgba(251, 113, 133, 0.5); }

    .studio-grid {
      flex: 1; min-height: 0; display: flex; overflow: hidden;
    }
    .left-rail {
      width: var(--left-w); min-width: 170px; max-width: 380px; flex: 0 0 auto;
      background: var(--bg-panel); border-right: 1px solid var(--border-soft);
      display: flex; flex-direction: column; overflow-y: auto; padding: 10px;
    }
    .left-rail.collapsed { display: none; }
    .right-rail {
      width: var(--right-w); min-width: 240px; max-width: 520px; flex: 0 0 auto;
      background: var(--bg-panel); border-left: 1px solid var(--border-soft);
      display: flex; flex-direction: column; overflow-y: auto; padding: 12px; gap: 12px;
    }
    .right-rail.collapsed { display: none; }
    .splitter {
      width: 5px; flex: 0 0 5px; cursor: col-resize; background: transparent;
      transition: background 0.15s;
    }
    .splitter:hover, .splitter.dragging { background: rgba(212, 168, 83, 0.45); }
    .main-pane {
      flex: 1; min-width: 0; display: flex; flex-direction: column; overflow: hidden;
      background: radial-gradient(circle at top right, rgba(56, 189, 248, 0.05), transparent 45%), var(--bg);
    }
    .pane-scroll { flex: 1; overflow-y: auto; padding: 16px 18px; }

    .nav-group { font-size: 10.5px; text-transform: uppercase; letter-spacing: 0.9px; color: var(--muted); margin: 12px 6px 6px; }
    .nav-item {
      display: flex; align-items: center; justify-content: space-between;
      padding: 8px 10px; border-radius: 8px; cursor: pointer; color: var(--text);
      border: 1px solid transparent; margin-bottom: 3px; font-weight: 500;
    }
    .nav-item:hover { background: var(--bg-card); }
    .nav-item.active { background: rgba(212, 168, 83, 0.14); border-color: var(--border); color: var(--gold-bright); }
    .nav-count { font-size: 11px; color: var(--muted); background: rgba(15, 23, 42, 0.7); padding: 1px 7px; border-radius: 999px; }

    .card {
      background: var(--bg-card); border: 1px solid var(--border-soft);
      border-radius: 10px; padding: 13px 14px; margin-bottom: 11px;
    }
    .card h3 { margin: 0 0 8px 0; font-size: 14px; color: var(--gold-bright); }
    .card-row { display: flex; align-items: center; justify-content: space-between; gap: 10px; flex-wrap: wrap; }
    .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(128px, 1fr)); gap: 10px; margin-bottom: 14px; }
    .stat-box {
      background: var(--bg-card); border: 1px solid var(--border-soft); border-radius: 10px; padding: 11px 12px;
    }
    .stat-val { font-size: 22px; font-weight: 800; color: var(--gold-bright); }
    .stat-lbl { font-size: 11px; color: var(--muted); margin-top: 2px; }

    .msg-bubble {
      background: var(--bg-panel); border: 1px solid var(--border-soft); border-left: 3px solid var(--cyan);
      border-radius: 9px; padding: 10px 12px; margin-bottom: 9px;
    }
    .msg-meta { display: flex; justify-content: space-between; gap: 8px; flex-wrap: wrap; font-size: 11.5px; color: var(--muted); margin-bottom: 5px; }
    .msg-body { white-space: pre-wrap; line-height: 1.5; color: var(--text); }
    .mono { font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 11.5px; }
    textarea, input[type="text"], input[type="date"], select {
      width: 100%; background: #070e19; color: var(--text); border: 1px solid var(--border-soft);
      border-radius: 8px; padding: 8px 10px; font-family: inherit; font-size: 13px;
    }
    textarea:focus, input:focus, select:focus { outline: none; border-color: var(--gold); }
    label { display: block; font-size: 11.5px; color: var(--muted); margin: 8px 0 4px; }

    /* Zen Mokugyo & Mallet Loader */
    .mokugyo-overlay {
      position: fixed; inset: 0; background: rgba(8, 16, 28, 0.78); backdrop-filter: blur(4px);
      display: none; align-items: center; justify-content: center; z-index: 9999; flex-direction: column; gap: 12px;
    }
    .mokugyo-overlay.show { display: flex; }
    .mokugyo-stage { position: relative; width: 140px; height: 116px; display: flex; align-items: center; justify-content: center; }
    .mokugyo-drum { width: 92px; height: 92px; object-fit: contain; filter: drop-shadow(0 0 18px rgba(212, 168, 83, 0.35)); animation: mokugyoPulse 1.1s ease-in-out infinite; }
    .mokugyo-mallet {
      position: absolute; width: 78px; right: 2px; top: 0; transform-origin: 85% 80%;
      animation: malletTap 1.1s ease-in-out infinite;
    }
    .mokugyo-ring {
      position: absolute; width: 90px; height: 90px; border-radius: 50%;
      border: 2px solid rgba(56, 189, 248, 0.55); animation: rippleOut 1.1s ease-out infinite;
    }
    @keyframes malletTap {
      0%, 100% { transform: rotate(-18deg); }
      45% { transform: rotate(8deg); }
      55% { transform: rotate(2deg); }
    }
    @keyframes mokugyoPulse {
      0%, 42%, 100% { transform: scale(1); }
      48% { transform: scale(0.96, 0.94); }
    }
    @keyframes rippleOut {
      0% { transform: scale(0.8); opacity: 0; }
      48% { transform: scale(0.95); opacity: 0.85; }
      100% { transform: scale(1.65); opacity: 0; }
    }

    .modal-backdrop {
      position: fixed; inset: 0; background: rgba(4, 9, 18, 0.78);
      display: none; align-items: center; justify-content: center; z-index: 9000;
    }
    .modal-backdrop.show { display: flex; }
    .modal-box {
      width: 440px; max-width: 92vw; background: var(--bg-panel); border: 1px solid var(--gold);
      border-radius: 14px; padding: 20px; box-shadow: 0 24px 60px rgba(0,0,0,0.65);
    }
    .main-pane, .pane-scroll, .card, .search-wrap, .stats-grid { min-width: 0; max-inline-size: 100%; overflow-wrap: anywhere; }
    @media (max-width: 900px) {
      html, body { height: auto; min-height: 100vh; overflow-y: auto; }
      .app-shell { height: auto; min-height: 100vh; }
      .topbar { height: auto; flex: 0 0 auto; flex-wrap: wrap; padding: 10px 12px; }
      .search-wrap { flex: 1 1 100%; max-width: none; }
      .top-actions { flex-wrap: wrap; }
      .brand-title, .brand-sub { white-space: normal; }
      .studio-grid { flex-direction: column; overflow: visible; }
      .left-rail, .right-rail { width: 100%; min-width: 0; max-width: none; border-right: none; border-left: none; }
      .splitter { display: none; }
    }
  </style>
</head>
<body>
<a class="skip-link" href="#mainContent">Skip to main content</a>
<div class="app-shell">
  <header class="topbar">
    <div class="brand">
      <img src="/assets/logo.png" alt="Roshi TalkingParents Logo" />
      <div>
        <div class="brand-title">Roshi's TalkingParents Studio</div>
        <div class="brand-sub">100% Local SHA-256 Vault · BIFF Guard · All 9 Modules</div>
      </div>
    </div>
    <div class="search-wrap">
      <label class="sr-only" for="globalSearch">Search TalkingParents vault</label>
      <input id="globalSearch" type="text" placeholder="Full-text FTS5 search across messages, calls, calendar, payments, PDFs..." />
      <button type="button" class="btn btn-cyan" onclick="runGlobalSearch()">Search</button>
    </div>
    <div class="top-actions">
      <span id="hostingBadge" class="pill ok" role="status" aria-live="polite">LOCAL ONLY</span>
      <span id="sessionBadge" class="pill warn" role="status" aria-live="polite">Checking...</span>
      <button type="button" class="btn" title="Toggle Left Panel" aria-label="Toggle Left Panel" onclick="togglePanel('left')">◧</button>
      <button type="button" class="btn" title="Toggle Right Inspector" aria-label="Toggle Right Inspector" onclick="togglePanel('right')">◨</button>
      <button type="button" class="btn" title="Theater Mode (T)" onclick="toggleTheater()">Theater</button>
      <button type="button" class="btn" title="Fullscreen (F)" onclick="toggleFullscreen()">Fullscreen</button>
      <button type="button" class="btn btn-cyan" id="installAppBtn" style="display:none;" onclick="openInstallModal()">Install App</button>
      <button type="button" class="btn btn-gold" onclick="triggerSync()">Sync Live</button>
    </div>
  </header>

  <div class="studio-grid">
    <aside id="leftRail" class="left-rail" role="tablist" aria-label="TalkingParents sections">
      <div class="nav-group">Communication</div>
      <button type="button" id="nav-overview" role="tab" aria-selected="true" aria-controls="mainContent" tabindex="0" class="nav-item active" data-tab="overview" onclick="switchTab('overview')"><span>Overview</span><span class="nav-count" id="cnt-overview">9</span></button>
      <button type="button" id="nav-messages" role="tab" aria-selected="false" aria-controls="mainContent" tabindex="-1" class="nav-item" data-tab="messages" onclick="switchTab('messages')"><span>Messages</span><span class="nav-count" id="cnt-threads">0</span></button>
      <button type="button" id="nav-calling" role="tab" aria-selected="false" aria-controls="mainContent" tabindex="-1" class="nav-item" data-tab="calling" onclick="switchTab('calling')"><span>Accountable Calling</span><span class="nav-count" id="cnt-calls">0</span></button>
      <button type="button" id="nav-calendar" role="tab" aria-selected="false" aria-controls="mainContent" tabindex="-1" class="nav-item" data-tab="calendar" onclick="switchTab('calendar')"><span>Shared Calendar</span><span class="nav-count" id="cnt-calendar">0</span></button>

      <div class="nav-group">Finance &amp; Records</div>
      <button type="button" id="nav-payments" role="tab" aria-selected="false" aria-controls="mainContent" tabindex="-1" class="nav-item" data-tab="payments" onclick="switchTab('payments')"><span>Payments (Read-Only)</span><span class="nav-count" id="cnt-payments">0</span></button>
      <button type="button" id="nav-info_library" role="tab" aria-selected="false" aria-controls="mainContent" tabindex="-1" class="nav-item" data-tab="info_library" onclick="switchTab('info_library')"><span>Info Library</span><span class="nav-count" id="cnt-info">0</span></button>
      <button type="button" id="nav-journal" role="tab" aria-selected="false" aria-controls="mainContent" tabindex="-1" class="nav-item" data-tab="journal" onclick="switchTab('journal')"><span>Personal Journal</span><span class="nav-count" id="cnt-journal">0</span></button>
      <button type="button" id="nav-vault_files" role="tab" aria-selected="false" aria-controls="mainContent" tabindex="-1" class="nav-item" data-tab="vault_files" onclick="switchTab('vault_files')"><span>Vault Files</span><span class="nav-count" id="cnt-vault">0</span></button>
      <button type="button" id="nav-records" role="tab" aria-selected="false" aria-controls="mainContent" tabindex="-1" class="nav-item" data-tab="records" onclick="switchTab('records')"><span>PDF Records &amp; Export</span><span class="nav-count" id="cnt-records">0</span></button>

      <div class="nav-group">Safety &amp; Ecosystem</div>
      <button type="button" id="nav-policy" role="tab" aria-selected="false" aria-controls="mainContent" tabindex="-1" class="nav-item" data-tab="policy" onclick="switchTab('policy')"><span>Safety &amp; Policy</span><span class="nav-count" id="cnt-policy">BIFF</span></button>
      <button type="button" id="nav-connect" role="tab" aria-selected="false" aria-controls="mainContent" tabindex="-1" class="nav-item" data-tab="connect" onclick="switchTab('connect')"><span>Connect &amp; LAN Share</span><span class="nav-count">QR</span></button>
    </aside>

    <div id="splitLeft" class="splitter" title="Drag to resize · Double-click to reset"></div>

    <main id="main-content" tabindex="-1" class="main-pane">
      <div id="mainContent" role="tabpanel" tabindex="-1" class="pane-scroll"></div>
    </main>

    <div id="splitRight" class="splitter" title="Drag to resize · Double-click to reset"></div>

    <aside id="rightRail" class="right-rail">
      <div class="card" style="margin:0;">
        <h3>BIFF De-Escalation Composer</h3>
        <div style="font-size:11.5px; color:var(--amber); margin-bottom:8px;">
          TalkingParents messages are permanently unalterable once sent. Always screen with BIFF first.
        </div>
        <label>Target Thread ID (blank for new thread)</label>
        <input id="biffThreadId" type="text" placeholder="e.g. 100001" />
        <label>Subject (required for new thread)</label>
        <input id="biffSubject" type="text" placeholder="e.g. Friday Pickup Schedule" />
        <label>Draft Message</label>
        <textarea id="biffBody" rows="5" placeholder="Write a brief, informative, neutral message..."></textarea>
        <div style="display:flex; gap:6px; margin-top:8px;">
          <button class="btn btn-cyan" style="flex:1;" onclick="runBiffCheck()">Check BIFF</button>
          <button class="btn" style="flex:1;" onclick="saveDraftOnly()">Save Draft</button>
        </div>
        <div id="biffResult" style="margin-top:10px; font-size:12px;"></div>
      </div>

      <div class="card" style="margin:0;">
        <h3>Quick Local SHA-256 PDF Export</h3>
        <label>Archive Title</label>
        <input id="pdfTitle" type="text" value="TalkingParents Local Verified Archive" />
        <label>Case / Matter Label (optional)</label>
        <input id="pdfCaseLabel" type="text" placeholder="Optional reference label" />
        <div style="display:flex; gap:6px;">
          <div style="flex:1;"><label>From (ISO)</label><input id="pdfFrom" type="text" placeholder="2026-01-01" /></div>
          <div style="flex:1;"><label>To (ISO)</label><input id="pdfTo" type="text" placeholder="2026-12-31" /></div>
        </div>
        <button class="btn btn-gold" style="width:100%; margin-top:10px;" onclick="generateLocalPdf()">Generate SHA-256 PDF Bundle</button>
        <div id="pdfResult" style="margin-top:8px; font-size:11.5px;"></div>
      </div>
    </aside>
  </div>
</div>

<div id="mokugyoLoader" class="mokugyo-overlay">
  <div class="mokugyo-stage">
    <div class="mokugyo-ring"></div>
    <img class="mokugyo-drum" src="/assets/mokugyo.png" alt="Zen Mokugyo" />
    <img class="mokugyo-mallet" src="/assets/mokugyo-mallet.png" alt="Mallet" />
  </div>
  <div id="mokugyoText" style="color:var(--gold-bright); font-weight:600;">Working peacefully...</div>
</div>

<div id="installModal" class="modal-backdrop">
  <div class="modal-box">
    <h3 style="margin-top:0; color:var(--gold-bright);">Install Roshi's TalkingParents Studio</h3>
    <p style="color:var(--muted); line-height:1.5;">
      Install as a standalone local desktop app pinned to <strong>https://roshi.talkingparents.local/</strong>.
    </p>
    <div style="display:flex; gap:8px; justify-content:flex-end; margin-top:14px;">
      <button class="btn" onclick="dismissInstallModal()">Not now</button>
      <button class="btn btn-gold" onclick="confirmInstallApp()">Install App</button>
    </div>
  </div>
</div>

<script>
const STATE = { tab: 'overview', overview: null, threads: [], selectedThreadId: null };
let deferredInstallPrompt = null;

function isCanonicalOrigin() {
  return window.location.protocol === 'https:' && window.location.hostname.toLowerCase() === 'roshi.talkingparents.local';
}
window.addEventListener('beforeinstallprompt', (e) => {
  if (!isCanonicalOrigin()) return;
  e.preventDefault();
  deferredInstallPrompt = e;
});

function showLoader(msg) {
  document.getElementById('mokugyoText').textContent = msg || 'Working peacefully...';
  document.getElementById('mokugyoLoader').classList.add('show');
}
function hideLoader() { document.getElementById('mokugyoLoader').classList.remove('show'); }

async function api(path, opts) {
  const res = await fetch(path, Object.assign({ headers: { 'Content-Type': 'application/json' } }, opts || {}));
  return await res.json();
}
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}

/* Panel persistence, resizing, Theater & Fullscreen */
function restorePanels() {
  const lw = localStorage.getItem('tp_left_w');
  const rw = localStorage.getItem('tp_right_w');
  if (lw) document.documentElement.style.setProperty('--left-w', lw + 'px');
  if (rw) document.documentElement.style.setProperty('--right-w', rw + 'px');
  if (localStorage.getItem('tp_left_collapsed') === '1') document.getElementById('leftRail').classList.add('collapsed');
  if (localStorage.getItem('tp_right_collapsed') === '1') document.getElementById('rightRail').classList.add('collapsed');
}
function togglePanel(side) {
  const el = document.getElementById(side === 'left' ? 'leftRail' : 'rightRail');
  el.classList.toggle('collapsed');
  localStorage.setItem(side === 'left' ? 'tp_left_collapsed' : 'tp_right_collapsed', el.classList.contains('collapsed') ? '1' : '0');
}
function toggleTheater() { document.body.classList.toggle('theater'); }
function toggleFullscreen() {
  if (!document.fullscreenElement) {
    document.body.classList.add('theater');
    document.documentElement.requestFullscreen?.().catch(() => {});
  } else {
    document.exitFullscreen?.().catch(() => {});
  }
}
document.addEventListener('fullscreenchange', () => {
  if (!document.fullscreenElement) document.body.classList.remove('theater');
});
document.addEventListener('keydown', (e) => {
  if (['INPUT','TEXTAREA','SELECT'].includes(document.activeElement?.tagName)) return;
  if (e.key === 't' || e.key === 'T') toggleTheater();
  if (e.key === 'f' || e.key === 'F') toggleFullscreen();
});

function setupSplitter(id, side, defaultPx, minPx, maxPx) {
  const el = document.getElementById(id);
  el.addEventListener('dblclick', () => {
    document.documentElement.style.setProperty(side === 'left' ? '--left-w' : '--right-w', defaultPx + 'px');
    localStorage.setItem(side === 'left' ? 'tp_left_w' : 'tp_right_w', String(defaultPx));
  });
  el.addEventListener('mousedown', (e) => {
    e.preventDefault();
    el.classList.add('dragging');
    const onMove = (ev) => {
      const px = side === 'left' ? ev.clientX : (window.innerWidth - ev.clientX);
      const clamped = Math.max(minPx, Math.min(maxPx, px));
      document.documentElement.style.setProperty(side === 'left' ? '--left-w' : '--right-w', clamped + 'px');
      localStorage.setItem(side === 'left' ? 'tp_left_w' : 'tp_right_w', String(clamped));
    };
    const onUp = () => {
      el.classList.remove('dragging');
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
  });
}

async function refreshOverview() {
  const ov = await api('/api/v1/overview');
  STATE.overview = ov;
  const c = ov.vault?.counts || {};
  document.getElementById('cnt-threads').textContent = c.threads || 0;
  document.getElementById('cnt-calls').textContent = c.calls || 0;
  document.getElementById('cnt-calendar').textContent = c.calendar_events || 0;
  document.getElementById('cnt-payments').textContent = c.payments || 0;
  document.getElementById('cnt-info').textContent = c.info_library || 0;
  document.getElementById('cnt-journal').textContent = c.journal_entries || 0;
  document.getElementById('cnt-vault').textContent = c.vault_files || 0;
  document.getElementById('cnt-records').textContent = c.records || 0;

  const hb = document.getElementById('hostingBadge');
  hb.textContent = ov.hosting?.mode === 'intranet' ? 'INTRANET (LAN)' : 'LOCAL ONLY';
  hb.className = 'pill ' + (ov.hosting?.mode === 'intranet' ? 'warn' : 'ok');

  const sb = document.getElementById('sessionBadge');
  sb.textContent = ov.session?.connected ? 'Session Ready' : 'Not Connected';
  sb.className = 'pill ' + (ov.session?.connected ? 'ok' : 'warn');
}

function switchTab(tab) {
  STATE.tab = tab;
  document.querySelectorAll('.nav-item').forEach(n => {
    const active = n.dataset.tab === tab;
    n.classList.toggle('active', active);
    n.setAttribute('aria-selected', active ? 'true' : 'false');
    n.setAttribute('tabindex', active ? '0' : '-1');
  });
  renderCurrentTab();
}

(function initTabKeyboard() {
  const rail = document.getElementById('leftRail');
  if (!rail) return;
  rail.addEventListener('keydown', (e) => {
    const tabs = Array.from(rail.querySelectorAll('.nav-item[role="tab"]'));
    if (!tabs.length) return;
    const idx = tabs.indexOf(document.activeElement);
    if (idx < 0) return;
    const isRtl = document.documentElement.dir === 'rtl';
    let next = -1;
    if (e.key === 'ArrowRight') next = (idx + (isRtl ? tabs.length - 1 : 1)) % tabs.length;
    else if (e.key === 'ArrowLeft') next = (idx + (isRtl ? 1 : tabs.length - 1)) % tabs.length;
    else if (e.key === 'ArrowDown') next = (idx + 1) % tabs.length;
    else if (e.key === 'ArrowUp') next = (idx + tabs.length - 1) % tabs.length;
    else if (e.key === 'Home') next = 0;
    else if (e.key === 'End') next = tabs.length - 1;
    if (next >= 0) {
      e.preventDefault();
      const target = tabs[next];
      switchTab(target.dataset.tab);
      target.focus();
    }
  });
})();

function syncTalkingParentsLocale() {
  const supported = ['en','es','zh-Hans','hi','ar','pt','fr','ja','ko','de'];
  const norm = (raw) => {
    if (!raw || typeof raw !== 'string') return null;
    const t = raw.trim();
    const ex = supported.find(s => s.toLowerCase() === t.toLowerCase());
    if (ex) return ex;
    try {
      if (typeof Intl !== 'undefined' && typeof Intl.Locale === 'function') {
        const loc = new Intl.Locale(t);
        const base = (loc.language || '').toLowerCase();
        if (base === 'zh') return 'zh-Hans';
        if (supported.includes(base)) return base;
      }
    } catch (_) {}
    const p = t.toLowerCase().split(/[-_]/)[0];
    if (p === 'zh') return 'zh-Hans';
    return supported.includes(p) ? p : null;
  };
  let q = null;
  try {
    const m = (window.location.search || '').match(/[?&]lang=([^&]+)/);
    if (m && m[1]) q = norm(decodeURIComponent(m[1]));
  } catch (_) {}
  let saved = null;
  try { saved = norm(window.localStorage.getItem('roshi_talkingparents_site_lang')); } catch (_) {}
  let navPick = null;
  const prefs = navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language];
  for (const tag of (prefs || [])) {
    navPick = norm(tag);
    if (navPick) break;
  }
  const chosen = q || saved || navPick || 'en';
  document.documentElement.lang = chosen;
  document.documentElement.dir = chosen === 'ar' ? 'rtl' : 'ltr';
  if (q) { try { window.localStorage.setItem('roshi_talkingparents_site_lang', chosen); } catch (_) {} }
}

async function renderCurrentTab() {
  const root = document.getElementById('mainContent');
  if (STATE.tab === 'overview') {
    await refreshOverview();
    const ov = STATE.overview;
    const c = ov.vault?.counts || {};
    root.innerHTML = `
      <div class="stats-grid">
        <div class="stat-box"><div class="stat-val">${c.threads||0}</div><div class="stat-lbl">Threads</div></div>
        <div class="stat-box"><div class="stat-val">${c.messages||0}</div><div class="stat-lbl">Messages</div></div>
        <div class="stat-box"><div class="stat-val">${c.calls||0}</div><div class="stat-lbl">Calls</div></div>
        <div class="stat-box"><div class="stat-val">${c.calendar_events||0}</div><div class="stat-lbl">Calendar</div></div>
        <div class="stat-box"><div class="stat-val">${c.payments||0}</div><div class="stat-lbl">Payments</div></div>
        <div class="stat-box"><div class="stat-val">${c.records||0}</div><div class="stat-lbl">PDF Records</div></div>
      </div>
      <div class="card">
        <div class="card-row">
          <h3>TWiN's Bridge Session &amp; Live Sync</h3>
          <div>
            <button class="btn btn-cyan" onclick="connectBridge()">Connect via TWiN's Bridge</button>
            <button class="btn btn-gold" onclick="triggerSync()">Sync All 9 Modules</button>
          </div>
        </div>
        <p style="color:var(--muted); margin:6px 0 0;">
          Session Connected: <strong>${ov.session?.connected ? 'Yes' : 'No'}</strong> ·
          TWiN's Bridge: <strong>${ov.twin_bridge?.connected ? 'Connected' : 'Standby'}</strong> ·
          Policy: <strong>${ov.policy?.read_only_mode ? 'Read-Only' : 'BIFF Explicit-Confirm Send'}</strong> ·
          Payments: <strong>Strictly Read-Only</strong>
        </p>
      </div>
      <div class="card">
        <h3>Offline Certified PDF / JSON / CSV Importer</h3>
        <div style="display:flex; gap:8px;">
          <input id="importPathInput" type="text" placeholder="Full local path to TalkingParents Certified PDF, JSON, CSV, ZIP, or folder..." />
          <button class="btn btn-gold" onclick="runImport()">Import</button>
        </div>
        <div id="importOut" style="margin-top:8px; font-size:12px;"></div>
      </div>
    `;
    return;
  }

  if (STATE.tab === 'messages') {
    const data = await api('/api/v1/threads?limit=100');
    STATE.threads = data.threads || [];
    if (!STATE.threads.length) {
      root.innerHTML = `<div class="card"><h3>No threads in local vault yet</h3><p style="color:var(--muted);">Connect via TWiN's Bridge and Sync Live, or import an Official TalkingParents Certified PDF Record.</p></div>`;
      return;
    }
    let html = '<div class="card"><h3>Conversation Threads</h3>';
    for (const t of STATE.threads) {
      html += `<div class="nav-item" onclick="openThread('${esc(t.thread_id)}')">
        <div><strong>${esc(t.subject)}</strong><div style="font-size:11.5px; color:var(--muted);">${esc(t.last_reply_name||'')} · ${esc(t.last_reply_preview||'')}</div></div>
        <span class="nav-count">${t.message_count||0} msgs</span>
      </div>`;
    }
    html += '</div><div id="threadDetailArea"></div>';
    root.innerHTML = html;
    return;
  }

  if (STATE.tab === 'calling') {
    const data = await api('/api/v1/calls');
    const items = data.calls || [];
    root.innerHTML = `<div class="card"><h3>Accountable Calling (${items.length})</h3>` +
      (items.length ? items.map(c => `<div class="msg-bubble"><div class="msg-meta"><strong>${esc(c.call_type)} · ${esc(c.caller_name)} → ${esc(c.callee_name)}</strong><span class="mono">${esc(c.started_at_utc)} (${c.duration_seconds||0}s)</span></div><div class="msg-body">${esc(c.transcript_text || 'No transcript cached yet.')}</div></div>`).join('') : '<p style="color:var(--muted);">No calls vaulted yet.</p>') + '</div>';
    return;
  }

  if (STATE.tab === 'calendar') {
    const data = await api('/api/v1/calendar');
    const items = data.events || [];
    root.innerHTML = `<div class="card"><h3>Shared Calendar (${items.length})</h3>` +
      (items.length ? items.map(ev => `<div class="msg-bubble"><div class="msg-meta"><strong>${esc(ev.title)}</strong><span class="mono">${esc(ev.start_at_utc)} → ${esc(ev.end_at_utc)}</span></div><div class="msg-body">${esc(ev.description||'')}</div></div>`).join('') : '<p style="color:var(--muted);">No calendar events vaulted yet.</p>') + '</div>';
    return;
  }

  if (STATE.tab === 'payments') {
    const data = await api('/api/v1/payments');
    const items = data.payments || [];
    root.innerHTML = `<div class="card"><h3>Accountable Payments Ledger — Strictly Read-Only (${items.length})</h3>` +
      (items.length ? items.map(p => `<div class="msg-bubble"><div class="msg-meta"><strong>$${Number(p.amount_usd||0).toFixed(2)} · ${esc(p.activity_type)} (${esc(p.status)})</strong><span class="mono">${esc(p.created_at_utc)}</span></div><div class="msg-body">${esc(p.payer_name)} → ${esc(p.payee_name)}: ${esc(p.memo||'')}</div></div>`).join('') : '<p style="color:var(--muted);">No payment records vaulted yet.</p>') + '</div>';
    return;
  }

  if (STATE.tab === 'info_library') {
    const data = await api('/api/v1/info-library');
    const items = data.cards || [];
    root.innerHTML = `<div class="card"><h3>Shared Info Library (${items.length})</h3>` +
      (items.length ? items.map(c => `<div class="msg-bubble"><div class="msg-meta"><strong>[${esc(c.tab_name)}] ${esc(c.title)}</strong><span class="mono">${esc(c.updated_at_utc)}</span></div><div class="msg-body">${esc(c.body)}</div></div>`).join('') : '<p style="color:var(--muted);">No Info Library cards vaulted yet.</p>') + '</div>';
    return;
  }

  if (STATE.tab === 'journal') {
    const data = await api('/api/v1/journal');
    const items = data.entries || [];
    root.innerHTML = `<div class="card"><h3>Personal Journal — Private (${items.length})</h3>` +
      (items.length ? items.map(j => `<div class="msg-bubble"><div class="msg-meta"><strong>${esc(j.title)}</strong><span class="mono">${esc(j.entry_date_utc)}</span></div><div class="msg-body">${esc(j.body)}</div></div>`).join('') : '<p style="color:var(--muted);">No journal entries vaulted yet.</p>') + '</div>';
    return;
  }

  if (STATE.tab === 'vault_files') {
    const data = await api('/api/v1/vault-files');
    const items = data.files || [];
    root.innerHTML = `<div class="card"><h3>TalkingParents Vault Files (${items.length})</h3>` +
      (items.length ? items.map(f => `<div class="msg-bubble"><div class="msg-meta"><strong>${esc(f.name)}</strong><span class="mono">${esc((f.file_sha256||'').slice(0,16))}</span></div></div>`).join('') : '<p style="color:var(--muted);">No vault files synced yet.</p>') + '</div>';
    return;
  }

  if (STATE.tab === 'records') {
    const data = await api('/api/v1/records');
    const items = data.records || [];
    root.innerHTML = `<div class="card"><h3>Official Certified PDFs &amp; Local SHA-256 Exports (${items.length})</h3>` +
      (items.length ? items.map(r => `<div class="msg-bubble"><div class="msg-meta"><strong>${esc(r.title)}</strong><span class="pill ${r.is_official_tp_record ? 'ok' : 'warn'}">${r.is_official_tp_record ? 'Official TP Certified' : 'Local SHA-256 Export'}</span></div><div class="mono">SHA-256: ${esc(r.file_sha256)} · Pages: ${r.page_count||0}${r.auth_code_16 ? ' · Auth Code: ' + esc(r.auth_code_16) : ''}</div><div style="font-size:11.5px; color:var(--muted); margin-top:4px;">${esc(r.local_path)}</div></div>`).join('') : '<p style="color:var(--muted);">No PDF records yet. Import an Official Certified PDF or generate a Local SHA-256 PDF from the right panel.</p>') + '</div>';
    return;
  }

  if (STATE.tab === 'policy') {
    const data = await api('/api/v1/policy');
    const p = data.policy || {};
    root.innerHTML = `<div class="card"><h3>Safety &amp; Privacy Policy</h3>
      <pre class="mono" style="white-space:pre-wrap; background:#070e19; padding:12px; border-radius:8px;">${esc(JSON.stringify(p, null, 2))}</pre>
      <div style="display:flex; gap:8px;">
        <button class="btn" onclick="toggleReadOnly(${!p.read_only_mode})">${p.read_only_mode ? 'Disable' : 'Enable'} Read-Only Mode</button>
      </div>
    </div>`;
    return;
  }

  if (STATE.tab === 'connect') {
    const h = await api('/api/v1/hosting');
    let shareHtml = '';
    try {
      const sh = await api('/api/v1/hosting/share');
      if (sh.qr_svg) {
        shareHtml = `<div style="margin-top:12px;"><div style="margin-bottom:6px; color:var(--muted);">Offline LAN QR Pairing (${esc(sh.default_url || '')})</div><div style="background:#fff; display:inline-block; padding:10px; border-radius:8px;">${sh.qr_svg}</div></div>`;
      }
    } catch {}
    root.innerHTML = `<div class="card"><h3>Local-Only vs Intranet (LAN) Hosting</h3>
      <p>Canonical URL: <strong>${esc(h.canonical_url)}</strong> · Mode: <strong>${esc(h.mode)}</strong></p>
      <div style="display:flex; gap:8px;">
        <button class="btn btn-gold" onclick="setHosting('${h.mode === 'intranet' ? 'disable_intranet' : 'enable_intranet'}')">${h.mode === 'intranet' ? 'Switch to Local Only' : 'Enable Intranet (LAN)'}</button>
        <button class="btn" onclick="setHosting('rotate_token')">Rotate Bearer Token</button>
      </div>
      ${shareHtml}
    </div>`;
  }
}

async function openThread(tid) {
  STATE.selectedThreadId = tid;
  document.getElementById('biffThreadId').value = tid;
  const data = await api('/api/v1/threads/' + encodeURIComponent(tid));
  const area = document.getElementById('threadDetailArea');
  if (!area) return;
  const msgs = data.messages || [];
  area.innerHTML = `<div class="card"><h3>${esc(data.thread?.subject || tid)} (${msgs.length} messages)</h3>` +
    msgs.map(m => `<div class="msg-bubble">
      <div class="msg-meta"><strong>${esc(m.sender_name||'Participant')}</strong><span class="mono">Sent: ${esc(m.sent_at_utc)} · Viewed: ${esc(m.viewed_at_utc||'—')} · SHA: ${esc((m.content_sha256||'').slice(0,12))}</span></div>
      <div class="msg-body">${esc(m.body)}</div>
    </div>`).join('') + '</div>';
}

async function runGlobalSearch() {
  const q = document.getElementById('globalSearch').value.trim();
  if (!q) return;
  showLoader('Searching FTS5 vault...');
  try {
    const res = await api('/api/v1/search?q=' + encodeURIComponent(q));
    const items = res.results || [];
    document.getElementById('mainContent').innerHTML = `<div class="card"><h3>FTS5 Search: "${esc(q)}" (${items.length} matches)</h3>` +
      (items.length ? items.map(r => `<div class="msg-bubble"><div class="msg-meta"><strong>[${esc(r.entity_type)}] ${esc(r.title||r.author||r.entity_id)}</strong><span class="mono">${esc(r.timestamp_utc)}</span></div><div class="msg-body">${esc(r.snippet)}</div></div>`).join('') : '<p style="color:var(--muted);">No matches found.</p>') + '</div>';
  } finally { hideLoader(); }
}

async function runBiffCheck() {
  const body = document.getElementById('biffBody').value;
  const subject = document.getElementById('biffSubject').value;
  const res = await api('/api/v1/biff', { method: 'POST', body: JSON.stringify({ body, subject }) });
  const b = res.biff || {};
  const cls = b.risk_level === 'low' ? 'ok' : (b.risk_level === 'high' ? 'high' : 'warn');
  document.getElementById('biffResult').innerHTML = `
    <div><span class="pill ${cls}">BIFF ${b.biff_score||0}/100 · ${esc(b.risk_level||'unknown').toUpperCase()}</span></div>
    <ul style="padding-left:16px; color:var(--muted); margin:6px 0;">${(b.suggestions||[]).map(s => `<li>${esc(s)}</li>`).join('')}</ul>
  `;
}

async function saveDraftOnly() {
  const body = document.getElementById('biffBody').value;
  const subject = document.getElementById('biffSubject').value;
  const thread_id = document.getElementById('biffThreadId').value;
  const res = await api('/api/v1/drafts', { method: 'POST', body: JSON.stringify({ body, subject, thread_id }) });
  document.getElementById('biffResult').innerHTML = `<span class="pill ok">Saved Draft ${esc(res.draft?.draft_id || '')}</span>`;
}

async function generateLocalPdf() {
  showLoader('Generating SHA-256 verified PDF bundle...');
  try {
    const res = await api('/api/v1/export-pdf', {
      method: 'POST',
      body: JSON.stringify({
        title: document.getElementById('pdfTitle').value,
        case_label: document.getElementById('pdfCaseLabel').value,
        date_from: document.getElementById('pdfFrom').value,
        date_to: document.getElementById('pdfTo').value,
      }),
    });
    document.getElementById('pdfResult').innerHTML = `<div class="pill ok">Exported ${res.page_count||0}p</div><div class="mono" style="margin-top:4px; word-break:break-all;">SHA-256: ${esc(res.pdf_sha256||'')}</div><div style="color:var(--muted); margin-top:2px; word-break:break-all;">${esc(res.pdf_path||'')}</div>`;
    await refreshOverview();
  } finally { hideLoader(); }
}

async function connectBridge() {
  showLoader("Connecting via TWiN's Bridge...");
  try {
    const res = await api('/api/v1/connect', { method: 'POST', body: JSON.stringify({}) });
    alert(res.status === 'connected' ? 'Connected via TWiN Bridge!' : (res.message || res.error || res.status));
    await refreshOverview();
  } finally { hideLoader(); }
}

async function triggerSync() {
  showLoader('Syncing TalkingParents modules into SHA-256 vault...');
  try {
    const res = await api('/api/v1/sync', { method: 'POST', body: JSON.stringify({}) });
    if (res.error) alert('Sync note: ' + res.error);
    await refreshOverview();
    renderCurrentTab();
  } finally { hideLoader(); }
}

async function runImport() {
  const path = document.getElementById('importPathInput').value.trim();
  if (!path) return;
  showLoader('Importing into SHA-256 vault...');
  try {
    const res = await api('/api/v1/import', { method: 'POST', body: JSON.stringify({ path }) });
    document.getElementById('importOut').innerHTML = `<pre class="mono">${esc(JSON.stringify(res, null, 2))}</pre>`;
    await refreshOverview();
  } finally { hideLoader(); }
}

async function toggleReadOnly(val) {
  await api('/api/v1/policy', { method: 'POST', body: JSON.stringify({ read_only_mode: val }) });
  renderCurrentTab();
}
async function setHosting(action) {
  await api('/api/v1/hosting', { method: 'POST', body: JSON.stringify({ action }) });
  await refreshOverview();
  renderCurrentTab();
}
function openInstallModal() { if (isCanonicalOrigin()) document.getElementById('installModal').classList.add('show'); }
async function dismissInstallModal() {
  document.getElementById('installModal').classList.remove('show');
  await api('/api/v1/app/dismiss-install', { method: 'POST', body: '{}' });
}
async function confirmInstallApp() {
  if (deferredInstallPrompt) { deferredInstallPrompt.prompt(); }
  await api('/api/v1/app/install', { method: 'POST', body: '{}' });
  document.getElementById('installModal').classList.remove('show');
  const btn = document.getElementById('installAppBtn');
  if (btn) btn.style.display = 'none';
}
async function checkAppInstallPrompt() {
  if (!isCanonicalOrigin()) return;
  try {
    const st = await api('/api/v1/app/status');
    const btn = document.getElementById('installAppBtn');
    if (!st.installed) {
      if (btn) btn.style.display = 'inline-block';
      if (!st.dismissed) openInstallModal();
    }
  } catch {}
}

syncTalkingParentsLocale();
restorePanels();
setupSplitter('splitLeft', 'left', 248, 170, 380);
setupSplitter('splitRight', 'right', 340, 240, 520);
if ('serviceWorker' in navigator && isCanonicalOrigin()) {
  navigator.serviceWorker.register('/sw.js').catch(() => {});
}
renderCurrentTab();
checkAppInstallPrompt();
</script>
</body>
</html>
"""


class _StudioHandler(BaseHTTPRequestHandler):
    vault: TalkingParentsVault

    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _send_json(self, obj: Any, status: int = 200) -> None:
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, data: bytes, content_type: str, status: int = 200) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0:
            return {}
        raw = self.rfile.read(min(length, 2_000_000))
        try:
            obj = json.loads(raw.decode("utf-8"))
            return obj if isinstance(obj, dict) else {}
        except Exception:
            return {}

    def _check_access(self, *, host_only: bool = False) -> bool:
        client_ip = self.client_address[0] if self.client_address else ""
        if is_loopback_request(client_ip, self.headers):
            return True
        cfg = load_hosting_config(self.vault.config_dir)
        if cfg.get("mode") != "intranet":
            self._send_json({"error": "Local-only mode enabled; LAN access forbidden."}, status=403)
            return False
        if host_only:
            self._send_json({"error": "Action restricted to local host machine."}, status=403)
            return False
        auth = self.headers.get("Authorization") or ""
        if not verify_bearer_token(auth, self.vault.config_dir):
            self._send_json({"error": "Bearer authentication required."}, status=401)
            return False
        return True

    def do_GET(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path == "/api/v1/health":
            self._send_json(
                {
                    "status": "ok",
                    "service_id": SERVICE_ID,
                    "service_name": SERVICE_NAME,
                    "version": __version__,
                    "canonical_url": f"{CANONICAL_URL}/",
                }
            )
            return

        if path == "/manifest.webmanifest":
            self._send_bytes(json.dumps(build_web_manifest()).encode("utf-8"), "application/manifest+json")
            return
        if path == "/sw.js":
            self._send_bytes(SERVICE_WORKER_JS.encode("utf-8"), "application/javascript; charset=utf-8")
            return
        if path.startswith("/assets/"):
            rel = Path(path[len("/assets/") :]).name
            asset = ASSETS_DIR / rel
            if asset.is_file():
                ctype, _ = mimetypes.guess_type(str(asset))
                self._send_bytes(asset.read_bytes(), ctype or "application/octet-stream")
                return
            self._send_json({"error": "Asset not found"}, status=404)
            return

        if not self._check_access():
            return

        if path in ("/", "/index.html"):
            self._send_bytes(DASHBOARD_HTML.encode("utf-8"), "text/html; charset=utf-8")
            return

        if path == "/api/v1/overview":
            bound_port = int(self.server.server_address[1]) if getattr(self, "server", None) else DEFAULT_DASHBOARD_PORT
            self._send_json(
                {
                    "service_id": SERVICE_ID,
                    "version": __version__,
                    "canonical_url": f"{CANONICAL_URL}/",
                    "vault": self.vault.get_stats(),
                    "session": get_session_health("default", config_dir=self.vault.config_dir),
                    "twin_bridge": get_twin_bridge_status(mcp_id=SERVICE_ID),
                    "policy": load_policy(self.vault.config_dir).to_dict(),
                    "hosting": get_hosting_status(self.vault.config_dir, port=bound_port),
                    "ecosystem": get_ecosystem_status(),
                }
            )
            return
        if path == "/api/v1/threads":
            limit = int((qs.get("limit") or ["50"])[0])
            q = (qs.get("q") or [""])[0]
            self._send_json({"threads": self.vault.list_threads(query=q, limit=limit)})
            return
        if path.startswith("/api/v1/threads/"):
            tid = urllib.parse.unquote(path[len("/api/v1/threads/") :])
            self._send_json(self.vault.get_thread_messages(tid))
            return
        if path == "/api/v1/calls":
            self._send_json({"calls": self.vault.list_calls()})
            return
        if path == "/api/v1/calendar":
            self._send_json({"events": self.vault.list_calendar_events()})
            return
        if path == "/api/v1/payments":
            self._send_json({"read_only": True, "payments": self.vault.list_payments()})
            return
        if path == "/api/v1/info-library":
            self._send_json({"cards": self.vault.list_info_library()})
            return
        if path == "/api/v1/journal":
            self._send_json({"entries": self.vault.list_journal_entries()})
            return
        if path == "/api/v1/vault-files":
            self._send_json({"files": self.vault.list_vault_files()})
            return
        if path == "/api/v1/records":
            self._send_json({"records": self.vault.list_records()})
            return
        if path == "/api/v1/drafts":
            self._send_json({"drafts": self.vault.list_drafts()})
            return
        if path == "/api/v1/watch-rules":
            self._send_json({"rules": self.vault.list_watch_rules()})
            return
        if path == "/api/v1/search":
            q = (qs.get("q") or [""])[0]
            self._send_json({"query": q, "results": self.vault.search(q)})
            return
        if path == "/api/v1/policy":
            self._send_json({"policy": load_policy(self.vault.config_dir).to_dict()})
            return
        if path == "/api/v1/hosting":
            bound_port = int(self.server.server_address[1]) if getattr(self, "server", None) else DEFAULT_DASHBOARD_PORT
            self._send_json(get_hosting_status(self.vault.config_dir, port=bound_port))
            return
        if path == "/api/v1/app/status":
            self._send_json(get_app_install_status(self.vault.config_dir))
            return

        self._send_json({"error": f"Unknown endpoint: {path}"}, status=404)

    def do_POST(self) -> None:
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        body = self._read_json()

        # All mutating / host operations require loopback host access
        if not self._check_access(host_only=True):
            return

        if path == "/api/v1/biff":
            pol = load_policy(self.vault.config_dir)
            self._send_json({"biff": analyze_biff(str(body.get("body") or ""), subject=str(body.get("subject") or ""), max_chars=pol.max_message_chars)})
            return
        if path == "/api/v1/drafts":
            pol = load_policy(self.vault.config_dir)
            msg = str(body.get("body") or "")
            subj = str(body.get("subject") or "")
            biff = analyze_biff(msg, subject=subj, max_chars=pol.max_message_chars)
            d = self.vault.save_draft(body=msg, subject=subj, thread_id=str(body.get("thread_id") or ""), biff_result=biff)
            self._send_json({"draft": d})
            return
        if path == "/api/v1/send":
            try:
                res = prepare_or_send_message(
                    self.vault,
                    body=str(body.get("body") or ""),
                    thread_id=str(body.get("thread_id") or ""),
                    subject=str(body.get("subject") or ""),
                    dry_run=bool(body.get("dry_run", True)),
                    confirm=bool(body.get("confirm", False)),
                    acknowledge_unalterable=bool(body.get("acknowledge_unalterable", False)),
                )
                self._send_json(res)
            except Exception as exc:
                self._send_json({"status": "blocked", "error": str(exc)}, status=403)
            return
        if path == "/api/v1/export-pdf":
            res = export_verified_pdf(
                self.vault,
                title=str(body.get("title") or "TalkingParents Local Verified Archive"),
                case_label=str(body.get("case_label") or ""),
                date_from=str(body.get("date_from") or ""),
                date_to=str(body.get("date_to") or ""),
                include_personal_journal=bool(body.get("include_personal_journal", False)),
            )
            self._send_json(res)
            return
        if path == "/api/v1/verify-pdf":
            self._send_json(verify_export_bundle(str(body.get("path") or "")))
            return
        if path == "/api/v1/import":
            try:
                self._send_json(import_path(str(body.get("path") or ""), self.vault))
            except Exception as exc:
                self._send_json({"status": "error", "error": str(exc)}, status=400)
            return
        if path == "/api/v1/connect":
            self._send_json(connect_via_twin_bridge(vault=self.vault))
            return
        if path == "/api/v1/sync":
            try:
                self._send_json(sync_talkingparents_live(self.vault, modules=body.get("modules")))
            except Exception as exc:
                self._send_json({"status": "error", "error": str(exc)}, status=400)
            return
        if path == "/api/v1/watch/check":
            self._send_json(evaluate_watch_rules(self.vault, run_live_check=bool(body.get("live", True))))
            return
        if path == "/api/v1/policy":
            pol = load_policy(self.vault.config_dir)
            if "read_only_mode" in body:
                pol.read_only_mode = bool(body["read_only_mode"])
            if "require_biff_review" in body:
                pol.require_biff_review = bool(body["require_biff_review"])
            if "block_high_conflict_sends" in body:
                pol.block_high_conflict_sends = bool(body["block_high_conflict_sends"])
            try:
                saved = save_policy(pol, self.vault.config_dir, allow_unlock_from_cli=False)
                self._send_json({"status": "updated", "policy": saved.to_dict()})
            except PolicyLockedError as exc:
                self._send_json({"status": "policy_locked", "error": str(exc)}, status=403)
            return
        if path == "/api/v1/hosting":
            bound_port = int(self.server.server_address[1]) if getattr(self, "server", None) else DEFAULT_DASHBOARD_PORT
            act = str(body.get("action") or body.get("mode") or "status").strip().lower()
            if act in ("enable_intranet", "intranet"):
                self._send_json(enable_intranet(self.vault.config_dir, port=bound_port))
            elif act in ("disable_intranet", "local_only"):
                self._send_json(disable_intranet(self.vault.config_dir, port=bound_port))
            elif act == "rotate_token":
                self._send_json(rotate_token(self.vault.config_dir, port=bound_port))
            else:
                self._send_json(get_hosting_status(self.vault.config_dir, port=bound_port))
            return
        if path == "/api/v1/app/install":
            self._send_json(mark_app_install_state(installed=True, state_dir=self.vault.config_dir))
            return
        if path == "/api/v1/app/dismiss-install":
            self._send_json(mark_app_install_state(dismissed=True, state_dir=self.vault.config_dir))
            return
        if path == "/api/v1/app/open":
            self._send_json(open_dashboard_window())
            return

        self._send_json({"error": f"Unknown POST endpoint: {path}"}, status=404)


def _is_port_open(port: int, host: str = "127.0.0.1") -> bool:
    try:
        with socket.create_connection((host, int(port)), timeout=0.25):
            return True
    except OSError:
        return False


def create_dashboard_server(
    *,
    port: int = DEFAULT_DASHBOARD_PORT,
    vault: TalkingParentsVault | None = None,
) -> tuple[ThreadingHTTPServer, int]:
    v = vault or TalkingParentsVault()
    cfg = load_hosting_config(v.config_dir, port=port)
    bind_host = str(cfg.get("bind_host") or "127.0.0.1")

    class BoundHandler(_StudioHandler):
        pass

    BoundHandler.vault = v
    def _lan_state(_handler: Any) -> dict[str, Any]:
        h = load_hosting_config(v.config_dir, port=port)
        return {
            "intranet_enabled": h.get("mode") == "intranet",
            "require_auth": bool(h.get("require_auth", True)),
            "bearer_token": str(h.get("bearer_token") or ""),
            "port": int(h.get("port") or port),
        }

    wrapped = wrap_handler_with_lan_share(
        BoundHandler,
        service_name=SERVICE_NAME,
        local_hostname=CANONICAL_HOSTNAME,
        get_state_fn=_lan_state,
    )
    server, actual_port, _fell_back = bind_http_server_with_fallback(
        ThreadingHTTPServer,
        bind_host,
        int(port),
        wrapped,
    )
    register_with_server_manager(
        port=actual_port,
        exposure_policy=str(cfg.get("mode") or "local_only"),
        auto_start=False,
    )
    return server, actual_port


def serve_dashboard(*, port: int = DEFAULT_DASHBOARD_PORT) -> None:
    server, _actual_port = create_dashboard_server(port=port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def ensure_dashboard_running(*, port: int = DEFAULT_DASHBOARD_PORT) -> dict[str, Any]:
    if _is_port_open(port):
        register_with_server_manager(port=port, auto_start=False)
        return {"status": "running", "port": int(port), "canonical_url": f"{CANONICAL_URL}/"}
    server, actual_port = create_dashboard_server(port=port)
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    return {"status": "started", "port": int(actual_port), "canonical_url": f"{CANONICAL_URL}/"}
