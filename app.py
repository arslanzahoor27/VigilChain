import atexit
import logging
import os
import threading
import time
import webbrowser

from datetime import datetime, timedelta
from pathlib import Path

from flask import Flask, jsonify, render_template, request, send_file

from config import (
    LOG_LEVEL,
    MONITOR_RECURSIVE,
    MONITOR_DEBOUNCE_SECONDS
)

from core.baseline import (
    create_baseline,
    get_baseline
)

from core.canary import (
    CANARY_FILES,
    create_canary_files
)

from core.folder_picker import select_folder
from core.hasher import calculate_file_hash
from core.monitor import VigilChainMonitor

from database.db import (
    initialize_database,
    check_database_connection,
    get_connection
)

from security.log_verifier import verify_audit_log
from security.pdf_report import generate_forensic_pdf


BASE_DIR = Path(__file__).resolve().parent
APP_URL = "http://127.0.0.1:5000"

logging.basicConfig(
    level=getattr(logging, LOG_LEVEL, logging.INFO),
    format="%(asctime)s | %(levelname)s | %(name)s | %(message)s"
)

logger = logging.getLogger("vigilchain")

app = Flask(__name__)

monitor = None
monitor_lock = threading.RLock()
protected_folder = None
_browser_opened = False


def open_browser_once(url: str = APP_URL, delay: float = 1.2) -> None:
    """Opens the dashboard in the default browser once server binds."""
    global _browser_opened

    def _launch():
        global _browser_opened
        time.sleep(delay)
        with monitor_lock:
            if _browser_opened:
                return
            _browser_opened = True
        try:
            webbrowser.open(url, new=2)
            logger.info("Opened dashboard in browser: %s", url)
        except Exception:
            logger.warning("Could not auto-open browser; visit %s manually", url)

    threading.Thread(target=_launch, daemon=True).start()


def validate_protected_folder(folder: Path) -> tuple[bool, str]:

    try:
        folder = folder.resolve(strict=True)
    except (OSError, RuntimeError):
        return False, "Selected folder does not exist or cannot be accessed"

    if not folder.is_dir():
        return False, "Selected path is not a directory"

    if folder == BASE_DIR or BASE_DIR.is_relative_to(folder):
        return False, (
            "Do not protect the VigilChain project folder or any folder "
            "containing it. Select a dedicated data folder instead."
        )

    return True, str(folder)


def reset_baseline_storage() -> None:
    """Safely clears previous folder baseline records regardless of exact table name."""
    with get_connection() as connection:
        tables = connection.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()

        for row in tables:
            table_name = row["name"]
            if "baseline" in table_name.lower():
                connection.execute(f'DELETE FROM "{table_name}"')

        connection.commit()


def validate_existing_baseline(folder: Path) -> tuple[bool, str]:

    records = get_baseline()

    if not records:
        return False, "No existing baseline found"

    for record in records:

        baseline_path = Path(record["file_path"])

        try:
            baseline_path.relative_to(folder)
        except ValueError:
            return False, "Existing baseline belongs to another folder"

        if not baseline_path.is_file() or baseline_path.is_symlink():
            return False, f"Baseline file is missing: {baseline_path}"

        current_hash = calculate_file_hash(baseline_path)

        if current_hash != record["file_hash"]:
            return False, f"Baseline integrity check failed: {baseline_path}"

    baseline_paths = {
        record["file_path"]
        for record in records
    }

    for filename in CANARY_FILES:

        canary_path = folder / filename

        if not canary_path.is_file() or canary_path.is_symlink():
            return False, f"Required canary file is missing: {filename}"

        if str(canary_path.resolve()) not in baseline_paths:
            return False, f"Canary is missing from baseline: {filename}"

    return True, "Existing baseline verified successfully"


def prepare_protected_folder(folder_path: str) -> tuple[bool, str]:

    global protected_folder

    folder = Path(folder_path).expanduser()

    valid, message = validate_protected_folder(folder)

    if not valid:
        return False, message

    folder = Path(message)

    records = get_baseline()

    if records:
        valid, message = validate_existing_baseline(folder)

        if valid:
            protected_folder = folder
            return True, "Existing trusted baseline loaded successfully"

        logger.info("Switching target perimeter; clearing old baseline records.")
        reset_baseline_storage()

    create_canary_files(folder)

    for filename, expected_content in CANARY_FILES.items():

        canary_path = folder / filename

        if not canary_path.is_file() or canary_path.is_symlink():
            return False, f"Canary creation failed: {filename}"

        actual_content = canary_path.read_text(encoding="utf-8")

        if actual_content != expected_content:
            canary_path.write_text(expected_content, encoding="utf-8")

    total_files = create_baseline(folder)

    if total_files < len(CANARY_FILES):
        return False, "Baseline creation did not include all canary files"

    protected_folder = folder

    logger.info(
        "Baseline created successfully with %s files",
        total_files
    )

    return True, f"Protection initialized with {total_files} baseline files"


@app.route("/")
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/select-folder", methods=["POST"])
def browse_for_folder():

    try:
        selected_folder = select_folder()

        if selected_folder is None:
            return jsonify({
                "success": False,
                "cancelled": True,
                "message": "Folder selection cancelled"
            })

        folder = Path(selected_folder).expanduser()

        valid, message = validate_protected_folder(folder)

        if not valid:
            return jsonify({
                "success": False,
                "message": message
            }), 400

        return jsonify({
            "success": True,
            "folder_path": message,
            "message": "Folder selected successfully"
        })

    except Exception:
        logger.exception("Native folder selection failed")

        return jsonify({
            "success": False,
            "message": "Unable to open the Windows folder selection dialog"
        }), 500


@app.route("/api/status", methods=["GET"])
def get_status():

    with monitor_lock:
        running = monitor is not None and monitor.is_running

    return jsonify({
        "running": running,
        "protected_folder": (
            str(protected_folder)
            if protected_folder is not None
            else None
        ),
        "baseline_files": len(get_baseline()),
        "audit_verification": verify_audit_log()
    })


@app.route("/api/protect", methods=["POST"])
def start_protection():

    global monitor

    data = request.get_json(silent=True) or request.form
    folder_path = data.get("folder_path", "")

    if not isinstance(folder_path, str) or not folder_path.strip():
        return jsonify({
            "success": False,
            "message": "Please provide a valid folder path"
        }), 400

    with monitor_lock:

        if monitor is not None and monitor.is_running:
            return jsonify({
                "success": False,
                "message": "Monitoring is already running"
            }), 409

        try:
            folder = Path(folder_path).expanduser()

            valid, message = validate_protected_folder(folder)

            if not valid:
                return jsonify({
                    "success": False,
                    "message": message
                }), 400

            folder = Path(message)

            success, message = prepare_protected_folder(str(folder))

            if not success:
                return jsonify({
                    "success": False,
                    "message": message
                }), 400

            monitor = VigilChainMonitor(
                protected_folder=folder,
                recursive=MONITOR_RECURSIVE,
                debounce_seconds=MONITOR_DEBOUNCE_SECONDS
            )

            monitor.start()

            logger.info("Protection started for %s", folder)

            return jsonify({
                "success": True,
                "message": message,
                "protected_folder": str(folder),
                "monitoring": True
            })

        except (OSError, RuntimeError, ValueError) as error:
            logger.exception("Protection setup failed")

            return jsonify({
                "success": False,
                "message": str(error)
            }), 400

        except Exception as error:
            logger.exception("Unexpected protection setup error")

            return jsonify({
                "success": False,
                "message": f"Setup error: {error}"
            }), 500


@app.route("/api/stop", methods=["POST"])
def stop_protection():

    global monitor

    with monitor_lock:

        if monitor is None:
            return jsonify({
                "success": False,
                "message": "Monitoring is not running"
            }), 409

        try:
            monitor.stop()
            monitor = None

            return jsonify({
                "success": True,
                "message": "Monitoring stopped successfully"
            })

        except Exception:
            logger.exception("Failed to stop monitoring")

            return jsonify({
                "success": False,
                "message": "Unable to stop monitoring"
            }), 500


@app.route("/api/events", methods=["GET"])
def get_events():

    try:
        limit = request.args.get("limit", default=100, type=int)
        hours = request.args.get("hours", default=None, type=int)

        if limit is None or not 1 <= limit <= 500:
            return jsonify({
                "success": False,
                "message": "Limit must be between 1 and 500"
            }), 400

        with get_connection() as connection:

            if hours is not None and hours > 0:
                cutoff = (datetime.now() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
                rows = connection.execute(
                    """
                    SELECT
                        id,
                        event_type,
                        file_path,
                        severity,
                        event_data,
                        created_at,
                        previous_hash,
                        current_hash
                    FROM audit_logs
                    WHERE created_at >= ?
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (cutoff, limit)
                ).fetchall()
            else:
                rows = connection.execute(
                    """
                    SELECT
                        id,
                        event_type,
                        file_path,
                        severity,
                        event_data,
                        created_at,
                        previous_hash,
                        current_hash
                    FROM audit_logs
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (limit,)
                ).fetchall()

        return jsonify({
            "success": True,
            "events": [dict(row) for row in rows]
        })

    except Exception:
        logger.exception("Unable to retrieve audit events")

        return jsonify({
            "success": False,
            "message": "Unable to retrieve audit events"
        }), 500


@app.route("/api/verify", methods=["GET"])
def verify_logs():

    result = verify_audit_log()

    status_code = 200 if result["valid"] else 500

    return jsonify(result), status_code


@app.route("/api/report/pdf", methods=["GET"])
def download_pdf_report():

    try:
        folder_str = str(protected_folder) if protected_folder is not None else None
        pdf_buffer = generate_forensic_pdf(protected_folder=folder_str)
        filename = f"VigilChain_Forensic_Report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"

        return send_file(
            pdf_buffer,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=filename
        )

    except Exception as error:
        logger.exception("Failed to generate PDF report")

        return jsonify({
            "success": False,
            "message": f"PDF generation failed: {error}"
        }), 500


def initialize_application():

    initialize_database()

    if not check_database_connection():
        raise RuntimeError("Database connection failed")

    logger.info("VigilChain database initialized successfully")


def shutdown_monitor():

    global monitor

    with monitor_lock:

        if monitor is not None:
            monitor.stop()
            monitor = None


atexit.register(shutdown_monitor)


if __name__ == "__main__":

    initialize_application()

    if not app.debug or os.environ.get("WERKZEUG_RUN_MAIN") == "true":
        open_browser_once(APP_URL, delay=1.2)

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=False,
        threaded=True
    )