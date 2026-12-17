
import hmac
import json
import sqlite3

from database.db import get_connection
from security.audit_logger import calculate_log_hash, GENESIS_HASH


VALID_SEVERITIES = {"Low", "Medium", "High", "Critical"}


def _valid_hash(value: str) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False

    try:
        int(value, 16)
        return True
    except ValueError:
        return False


def verify_audit_log() -> dict:
    verified_records = 0
    failed_record = None

    try:
        with get_connection() as connection:
            rows = connection.execute(
                """
                SELECT
                    id,
                    event_type,
                    file_path,
                    severity,
                    event_data,
                    previous_hash,
                    current_hash
                FROM audit_logs
                ORDER BY id ASC
                """
            ).fetchall()

        total_records = len(rows)
        expected_previous_hash = GENESIS_HASH

        for row in rows:
            record_id = row["id"]

            previous_hash = row["previous_hash"]
            current_hash = row["current_hash"]
            event_data = row["event_data"]

            if not _valid_hash(previous_hash):
                failed_record = record_id
                reason = "Invalid previous hash format"
                break

            if not _valid_hash(current_hash):
                failed_record = record_id
                reason = "Invalid current hash format"
                break

            if not hmac.compare_digest(
                previous_hash,
                expected_previous_hash
            ):
                failed_record = record_id
                reason = "Previous hash does not match the chain"
                break

            try:
                event = json.loads(event_data)
            except (TypeError, json.JSONDecodeError):
                failed_record = record_id
                reason = "Event data is not valid JSON"
                break

            if not isinstance(event, dict):
                failed_record = record_id
                reason = "Event data must be a JSON object"
                break

            required_fields = {
                "event_type",
                "file_path",
                "severity"
            }

            if not required_fields.issubset(event):
                failed_record = record_id
                reason = "Required event fields are missing"
                break

            if not all(
                isinstance(event[field], str)
                for field in required_fields
            ):
                failed_record = record_id
                reason = "Invalid event field types"
                break

            if event["severity"] not in VALID_SEVERITIES:
                failed_record = record_id
                reason = "Invalid severity value"
                break

            if (
                event["event_type"] != row["event_type"]
                or event["file_path"] != row["file_path"]
                or event["severity"] != row["severity"]
            ):
                failed_record = record_id
                reason = "Database columns do not match the original event data"
                break

            calculated_hash = calculate_log_hash(
                event_data,
                previous_hash
            )

            if not hmac.compare_digest(
                calculated_hash,
                current_hash
            ):
                failed_record = record_id
                reason = "Record hash verification failed"
                break

            verified_records += 1
            expected_previous_hash = current_hash

        if failed_record is not None:
            return {
                "valid": False,
                "status": "TAMPERED",
                "message": reason,
                "total_records": total_records,
                "verified_records": verified_records,
                "failed_record": failed_record
            }

        return {
            "valid": True,
            "status": "VALID",
            "message": "Audit log integrity verified successfully",
            "total_records": total_records,
            "verified_records": verified_records,
            "failed_record": None
        }

    except sqlite3.Error:
        return {
            "valid": False,
            "status": "ERROR",
            "message": "Unable to access the audit database",
            "total_records": 0,
            "verified_records": verified_records,
            "failed_record": None
        }
