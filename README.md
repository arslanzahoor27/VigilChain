# VigilChain: Real-Time File Integrity Guard & Audit Chain

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-Web%20App-000000?logo=flask&logoColor=white)
![SQLite](https://img.shields.io/badge/Database-SQLite-003B57?logo=sqlite&logoColor=white)
![License](https://img.shields.io/badge/License-All%20Rights%20Reserved-059669)

**VigilChain** is a real-time local File Integrity Monitoring (FIM) and tamper-evident forensic audit logging system built with Python and Flask. It continuously watches a protected directory for file system mutations, classifies risk severity using rule-based analysis, seals every event inside a SHA-256 hash chain, visualizes time-synchronized analytics on a modern web dashboard, and exports clean forensic PDF reports.

---

## Key Features

- **Real-Time Folder Monitoring:** Watches a selected local directory for `CREATED`, `MODIFIED`, `RENAMED`/`MOVED`, and `DELETED` events.
- **Canary / Decoy Trap Detection:** Supports decoy canary files inside the protected root directory to detect unauthorized access or tampering immediately.
- **4-Level Severity Classification:**
  - **Low:** Harmless, non-destructive actions such as normal file creation.
  - **Medium:** Moderate changes such as single-file modification, rename, or move.
  - **High:** Elevated or burst activity, such as multiple files (`2+`) modified across tracked events.
  - **Critical:** Any file deletion/removal or canary/decoy trap trigger.
- **Tamper-Evident SHA-256 Audit Chain:** Every logged event links its `current_hash` to the previous record's `previous_hash` (starting from `GENESIS_BLOCK`). Built-in verification returns `VERIFIED`, `EMPTY`, or `TAMPERED`.
- **Time-Synchronized Analytics Dashboard:**
  - Automatically converts UTC timestamps from SQLite into the user's local device timezone so hourly charts and live counts match the system clock.
  - **Activity History:** Switch between **Last 7 Days** and **Last 12 Hours** (rolling hourly slots with exact hover tooltips).
  - **Severity Scale:** Toggle between **All Recorded Events** and **Last 1 Hour (Live)** with a dynamic SVG donut chart and breakdown bars.
  - **Live Event Stream & Notifications:** Terminal-style real-time feed plus a notification bell for High/Critical alerts with automatic seen-state tracking.
  - **Deep Forensic Detail Inspector:** Click any event row, KPI card, or details button to inspect full file paths, timestamps, event metadata, and SHA-256 block hashes.
  - **Dark / Light Theme & Settings:** Persistent theme toggle, configurable UI polling interval (`3s` / `5s` / `10s`), default chart window, and scroll-sync navigation.
- **Forensic PDF Report Generator:** Exports downloadable A4 PDF reports using `ReportLab` and `Matplotlib`, featuring:
  - Custom Shield-V vector emblem and clean `Times New Roman` typography.
  - Executive summary cards (`Protected Files`, `Last 1 Hour Live`, `Last 12 Hours`, `Last 7 Days`, and `Audit Chain` verdict).
  - Multi-panel charts: **7-Day Activity Trend**, **Last 12 Hours (Synced)**, and **Severity Comparison (7-Day vs. Last 1 Hr Live)**.
  - Severity policy criteria matrix, recent file changes table, and weekly activity log with wrapped paths and SHA-256 digests.

---

## Tech Stack

- **Backend:** Python 3, Flask
- **Database:** SQLite (`database/vigilchain.db`)
- **Analytics & Reporting:** Matplotlib, ReportLab
- **Frontend:** HTML5, CSS3, Vanilla JavaScript (SVG Donut Charts, Canvas Cyber-Aegis Core)

---

## Project Structure

```text
VigilChain/
├── app.py                  # Flask server, API routes, and browser launcher
├── config.py               # Application configuration settings
├── core/                   # File watcher, detector, hasher, severity rules, canary, folder picker
├── database/               # SQLite connection and schema setup (db.py)
├── notifications/          # Alert / notification logic
├── security/               # Audit logger, SHA-256 log verifier, forensic PDF report generator
├── static/                 # Dashboard styling (style.css) and client logic (script.js)
├── templates/              # Main web interface (dashboard.html)
├── .gitignore              # Excludes venv/, __pycache__/, and local *.db files
├── requirements.txt        # Python dependencies
└── README.md               # Project documentation
```

---

## Installation & Setup (Windows PowerShell)

### 1. Clone the Repository
```powershell
git clone [https://github.com/arslanzahoor27/VigilChain.git](https://github.com/arslanzahoor27/VigilChain.git)
cd VigilChain
```

### 2. Create and Activate a Virtual Environment
```powershell
python -m venv venv
.\venv\Scripts\Activate.ps1
```
> If PowerShell blocks script execution, you can run Python directly using `.\venv\Scripts\python.exe`.

### 3. Install Dependencies
```powershell
pip install -r requirements.txt
```
Core packages required:
- `Flask`
- `matplotlib`
- `reportlab`
- `gunicorn` *(optional, for Linux/cloud WSGI deployments)*

### 4. Run VigilChain
```powershell
python app.py
```
If the browser does not open automatically, visit:
```text
[http://127.0.0.1:5000](http://127.0.0.1:5000)
```

---

## API Endpoints Overview

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/api/status` | Returns monitoring state, baseline file count, protected folder path, and audit chain verdict |
| `GET` | `/api/events?limit=500` | Returns recent audit log events ordered newest first |
| `POST` | `/api/select-folder` | Opens the local OS folder picker dialog |
| `POST` | `/api/protect` | Starts real-time file monitoring on the selected `folder_path` |
| `POST` | `/api/stop` | Stops the active monitoring session |
| `GET` | `/api/verify` | Performs full cryptographic verification of the SHA-256 audit chain |
| `GET` | `/api/report/pdf` | Generates and downloads the forensic A4 PDF report |

---

## Remote Demo / Live Public Access

Because VigilChain monitors local Windows folders and stores logs in a local SQLite database, the most reliable way to share a live working demo is via port forwarding or a tunnel while `app.py` runs on your machine:

- **VS Code Port Forwarding:** Open the **Ports** tab next to Terminal, forward port `5000`, set visibility to **Public**, and share the generated URL.
- **ngrok Tunnel:** Run `ngrok http 5000` (after configuring your authtoken) to share a live HTTPS link.

---

## Recommended `.gitignore`

Do not push virtual environments, cache directories, or local SQLite databases containing personal test logs:

```gitignore
venv/
__pycache__/
*.py[cod]
*.db
.env
```

---

## Team & Contributors

- **Muhammad Arslan** - [@arslanzahoor27](https://github.com/arslanzahoor27)
- **Hadia Azhar** - [@hadiaazhar30-art](https://github.com/hadiaazhar30-art)
- **Khudeejah Noor** - [@khadeejanoor99-design](https://github.com/khadeejanoor99-design)

---

## License

All Rights Reserved (c) 2026 VigilChain | Muhammad Arslan, Hadia Azhar, Khudeejah Noor.
