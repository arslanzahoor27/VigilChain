# VigilChain - Real-Time File Integrity Guard & Tamper-Evident Audit Chain

VigilChain is a Python and Flask-based local file integrity monitoring (FIM) and forensic audit logging system. It watches a protected directory in real time, tracks file system mutations, classifies risk severity using rule-based analysis, seals every event inside a SHA-256 hash chain, visualizes time-synchronized analytics on a modern web dashboard, and exports professional forensic PDF reports.

## Key Features

- **Real-Time Folder Monitoring:** Continuously monitors a selected local directory for file `CREATED`, `MODIFIED`, `RENAMED`/`MOVED`, and `DELETED` events.
- **Canary / Decoy Trap Detection:** Supports canary decoy files inside the protected root directory to flag unauthorized access or tampering immediately.
- **Refined 4-Level Severity Classification:**
  - **Low:** Harmless, non-destructive actions such as normal file creation.
  - **Medium:** Moderate changes such as single-file modification or rename/move.
  - **High:** Elevated or burst activity, such as multiple files (`2+`) modified across tracked events.
  - **Critical:** Any file deletion/removal or canary/decoy trap trigger.
- **Tamper-Evident SHA-256 Audit Chain:** Every logged event links its `current_hash` to the previous record's `previous_hash` (starting from `GENESIS_BLOCK`). Built-in chain verification returns `VERIFIED`, `EMPTY`, or `TAMPERED` alerts.
- **Time-Synchronized Analytics Dashboard:**
  - Converts UTC database timestamps (`created_at`) to the user's exact local device timezone so hourly charts and live counts match the system clock.
  - **Activity History:** Switch between **Last 7 Days** and **Last 12 Hours** (rolling hourly slots with exact hover tooltips).
  - **Severity Scale:** Toggle between **All Recorded Events** and **Last 1 Hour (Live)** with a dynamic SVG donut chart and breakdown bars.
  - **Live Event Stream & Notifications:** Real-time terminal-style event feed plus a notification bell for High/Critical alerts with automatic seen-state tracking.
  - **Deep Forensic Detail Inspector:** Click any event row, KPI card, or chart details button to inspect full file paths, timestamps, event metadata, and SHA-256 block hashes.
  - **Dark / Light Theme & Settings:** Persistent theme preference, configurable UI polling interval (`3s` / `5s` / `10s`), default chart window, and scroll-sync navigation.
- **Forensic PDF Report Generator:** Exports downloadable A4 PDF reports using `ReportLab` and `Matplotlib`, featuring:
  - Custom Shield-V vector emblem and clean serif (`Times New Roman`) typography.
  - Executive summary cards (`Protected Files`, `Last 1 Hour Live`, `Last 12 Hours`, `Last 7 Days`, and `Audit Chain` verdict).
  - Multi-panel charts: **7-Day Activity Trend**, **Last 12 Hours (Synced)**, and **Severity Comparison (7-Day vs. Last 1 Hr Live)**.
  - Severity policy criteria matrix, recent file changes table, and weekly activity log with wrapped file paths and SHA-256 digests.

## Tech Stack

- **Backend:** Python 3, Flask
- **Database:** SQLite (`database/vigilchain.db`)
- **Analytics & Reporting:** Matplotlib, ReportLab
- **Frontend:** HTML5, CSS3, Vanilla JavaScript (SVG charts, Canvas cyber-aegis core)

## Project Structure

```text
VigilChain/
├── app.py                  # Flask server, API routes, and browser launcher
├── config.py               # Application configuration settings
├── core/                   # File watcher, detector, hasher, severity rules, canary, folder picker
├── database/               # SQLite connection and audit/baseline tables (vigilchain.db)
├── notifications/          # Alert / notification logic
├── security/               # Audit logger, SHA-256 log verifier, forensic PDF report generator
├── static/                 # Dashboard styling (style.css) and client logic (script.js)
├── templates/              # Main web interface (dashboard.html)
└── requirements.txt        # Python dependencies
