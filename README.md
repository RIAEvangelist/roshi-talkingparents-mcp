<!-- mcp-name: io.github.RIAEvangelist/roshi-talkingparents-mcp -->

<p align="center">
  <a href="https://riaevangelist.github.io/roshi-talkingparents-mcp/">
    <img src="assets/roshi-talkingparents-mcp-header.png" alt="Roshi's TalkingParents MCP Sanctuary Header" width="100%" />
  </a>
</p>

<h1 align="center">Roshi's TalkingParents MCP</h1>

<p align="center">
  <strong>100% Local-First TalkingParents Archive, SQLite FTS5 Search, BIFF De-Escalation Guard, Certified PDF Importer &amp; Court-Ready SHA-256 PDF Export Studio</strong>
</p>

<p align="center">
  <a href="https://riaevangelist.github.io/roshi-talkingparents-mcp/"><strong>Documentation Site</strong></a> ·
  <a href="https://riaevangelist.github.io/roshi-talkingparents-mcp/modules.html">All 9 Modules</a> ·
  <a href="https://riaevangelist.github.io/roshi-talkingparents-mcp/security.html">Safety &amp; SHA-256 Integrity</a> ·
  <a href="https://riaevangelist.github.io/roshi-talkingparents-mcp/tools.html">MCP Tools</a> ·
  <a href="https://riaevangelist.github.io/roshi-talkingparents-mcp/setup.html">Setup &amp; CLI</a> ·
  <a href="https://roshi.thewizardnexus.com/"><strong>Roshi Storefront</strong></a> &middot;
  <a href="https://thewizardnexus.com/"><strong>The Wizard Nexus</strong></a> &middot;
  <a href="https://github.com/RIAEvangelist/roshi-talkingparents-mcp"><strong>GitHub Repository</strong></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/version-0.1.0-d4a853?style=flat-square" alt="Version 0.1.0" />
  <img src="https://img.shields.io/badge/python-%3E%3D3.10-38bdf8?style=flat-square" alt="Python >= 3.10" />
  <img src="https://img.shields.io/badge/MCP-stdio%20%7C%20Streamable%20HTTP-0f172a?style=flat-square" alt="MCP Protocol" />
  <img src="https://img.shields.io/badge/AI%20Hosts-Hermes%20%7C%20OpenClaw%20%7C%20Antigravity%20%7C%20Claude%20%7C%20Codex%20%7C%20VS%20Code-34d399?style=flat-square" alt="Multi-AI Hosts" />
  <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-64748b?style=flat-square" alt="Cross-Platform" />
  <img src="https://img.shields.io/badge/license-MIT-d4a853?style=flat-square" alt="MIT License" />
</p>

<p align="center">
  <strong>Available On:</strong>
  <a href="https://github.com/RIAEvangelist/roshi-talkingparents-mcp">GitHub Repository</a> ·
  <a href="https://pypi.org/project/roshi-talkingparents-mcp/">PyPI</a> ·
  <a href="https://glama.ai/mcp/servers/@RIAEvangelist/roshi-talkingparents-mcp">Glama Directory</a>
</p>

> **100% Local-First Architecture:** `roshi-talkingparents-mcp` is designed to be **installed and run locally on your own machine, device, or private server** — never a cloud SaaS. All TalkingParents records, encrypted session cookies, SQLite FTS5 indexes, audio recordings, and SHA-256 PDF archives stay strictly on hardware you control (optional Intranet/LAN sharing is opt-in only and protected by Bearer authentication).

---

## Why Roshi's TalkingParents MCP?

Co-parenting records in TalkingParents are permanently unalterable and routinely relied upon in family court. **Roshi's TalkingParents MCP** brings all **9 TalkingParents modules** into a searchable, cryptographically verified local vault with first-class support for **Hermes**, **Antigravity**, **Claude Code**, **Codex**, **OpenClaw**, **goose**, **VS Code**, and standalone CLI scripts:

- **All 9 TalkingParents Modules**: Secure Messaging (with UTC timestamps, viewed read receipts & sentiment scores), Attachments, Accountable Calling (audio/video calls, voicemails, transcripts & local diarization handoff), Shared Calendar, Accountable Payments (**strictly read-only**), Info Library, Personal Journal (private & opt-in for exports), Vault Files, and Certified Records.
- **TWiN's Bridge MV3 First + Headless JWT Refresh**: Captures your signed-in browser session cleanly via TWiN's Bridge with zero password prompts and zero CDP nags, then refreshes tokens headlessly over `https://tpapi.talkingparents.com/`.
- **BIFF De-Escalation Pre-Send Guard**: Because TalkingParents messages can never be edited or deleted once sent, every draft is scored locally on **Brief, Informative, Friendly, Firm** criteria (plus optional local LLM rewrite via Roshi's Environment / Model Manager) and gated behind `dry_run=True`, `confirm=True`, `acknowledge_unalterable=True`, and a CLI-lockable `read_only_mode`.
- **Official Certified PDF Importer**: Imports official TalkingParents Certified PDF Records, extracts their 16-digit authentication code, computes file SHA-256 digests, and parses threads & timestamps into SQLite FTS5.
- **Court-Ready Local SHA-256 PDF Generator**: Exports clean, paginated PDF archives with UTC timestamps, read receipts, Chain Root SHA-256 Verification Certificate appendix, `MANIFEST_SHA256.json`, `.sha256` checksum sidecar, and honest provenance disclosure distinguishing local archives from official TalkingParents 16-digit Certified Records.
- **Multi-Column Roshi TalkingParents Studio (`https://roshi.talkingparents.local/`)**: Resizable/minimizable side panels, Theater Mode (`T`), Fullscreen (`F`), Zen Mokugyo loader, live BIFF composer, PDF export builder, and opt-in offline LAN QR pairing.

## Quick Start

```bash
git clone https://github.com/RIAEvangelist/roshi-talkingparents-mcp.git
cd roshi-talkingparents-mcp
python bootstrap_mcp.py
```

### Standalone CLI (Hermes / OpenClaw / Terminal)

```bash
pip install -e .
roshi-talkingparents-cli doctor
roshi-talkingparents-cli connect
roshi-talkingparents-cli sync
roshi-talkingparents-cli search "pickup schedule"
roshi-talkingparents-cli import /path/to/TalkingParents_Certified_Record.pdf
roshi-talkingparents-cli export-pdf --title "Q4 Communication Archive"
roshi-talkingparents-cli verify-pdf /path/to/MANIFEST_SHA256.json
roshi-talkingparents-cli policy lock
roshi-talkingparents-cli hosting open-dashboard
```

## Local Storage Paths (Strictly Outside Source Repositories)

- **Windows**: `%LOCALAPPDATA%\TWiN\Roshi-MCP\talkingparents\` (`state/`, `vault/`, `exports/`, `logs/`)
- **macOS**: `~/Library/Application Support/TWiN/Roshi-MCP/talkingparents/`
- **Linux**: `${XDG_DATA_HOME:-~/.local/share}/TWiN/Roshi-MCP/talkingparents/`
- Override with `TWIN_ROSHI_HOME` or `ROSHI_TALKINGPARENTS_HOME`.

## Ecosystem Integration

- **Roshi Server Manager** (`https://roshi.servers.local/`): Auto-registers on-demand (`auto_start=False`) under canonical HTTPS `https://roshi.talkingparents.local/` (port `8809`).
- **Roshi Environment & Model Manager** (`https://roshi.env.local/` / `https://roshi.models.local/`): Local LLM BIFF rewrite delegation.
- **Roshi Transcription MCP** (`https://roshi.transcription.local/`): Local GPU speaker diarization for vaulted Accountable Calling recordings.
- **Roshi Agent Board & Speech MCP** (`https://roshi.board.local/` / `https://roshi.speech.local/`): Coalesced watch-rule alerts for new TalkingParents activity.

## Accessibility & Internationalization (WAI-ARIA 1.2 + 10 Locales)

The documentation site and local status/intranet UI ([`site/app.js`](site/app.js), [`talkingparents_mcp/dashboard.py`](talkingparents_mcp/dashboard.py), [`talkingparents_mcp/hosting.py`](talkingparents_mcp/hosting.py), [`talkingparents_mcp/lan_share.py`](talkingparents_mcp/lan_share.py)) provide accessible, localized interfaces:
- **WAI-ARIA 1.2 & Keyboard Ergonomics:** Semantic landmarks, skip-to-content navigation, accessible labels/status announcements, responsive mobile layouts, and keyboard focus management.
- **10 Languages with RTL Support (`Intl.Locale`):** Browser auto-detection and switcher support for `en`, `es`, `zh-Hans`, `hi`, `ar` (RTL `dir="rtl"`), `pt`, `fr`, `ja`, `ko`, `de`.

## The Wizard Nexus & Roshi Ecosystem

**Roshi's TalkingParents MCP** (`v0.1.0`) is built by **RIAEvangelist (Roshi)** as part of **The Wizard Nexus (TWiN)** local-first family-court evidence archive and de-escalation ecosystem:
- **The Wizard Nexus:** [https://thewizardnexus.com/](https://thewizardnexus.com/) | **Technology & Architecture:** [https://thewizardnexus.com/technology.html](https://thewizardnexus.com/technology.html)
- **Roshi MCP Environment & Storefront:** [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/)
- **Companion TWiN Platforms:** **Redress** ([https://redress.thewizardnexus.com/](https://redress.thewizardnexus.com/)) | **Sentinel** ([https://sentinel.thewizardnexus.com/](https://sentinel.thewizardnexus.com/)) | **PreCrisis** ([https://precrisis.ai/](https://precrisis.ai/))
- **Documentation Site:** [https://riaevangelist.github.io/roshi-talkingparents-mcp/](https://riaevangelist.github.io/roshi-talkingparents-mcp/)

## License

MIT License. See [LICENSE](LICENSE). Commercial storefront and ecosystem information: [https://roshi.thewizardnexus.com/](https://roshi.thewizardnexus.com/).
