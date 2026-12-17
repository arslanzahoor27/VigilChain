
import hashlib
import json
import hmac

from collections.abc import Mapping
from typing import Any

from database.db import get_connection


GENESIS_HASH = "0" * 64

VALID_SEVERITIES = {
    "Low",
    "Medium",
    "High",
    "Critical"
}


def _is_valid_hash(value: str) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False

    try:
        int(value, 16)
        return True
    except ValueError:
        return False


def calculate_log_hash(
    event_data: str,
    previous_hash: str
) -> str:

    if not isinstance(event_data, str):
        raise TypeError("Event data must be a string")

    if not _is_valid_hash(previous_hash):
        raise ValueError("Invalid previous hash")

    content = previous_hash + event_data

    return hashlib.sha256(
        content.encode("utf-8")
    ).hexdigest()


def append_audit_event(event: Mapping[str, Any]) -> dict:

    if not isinstance(event, Mapping):
        raise TypeError("Event must be a mapping")

    required_fields = {
        "event_type",
        "file_path",
        "severity"
    }

    if not required_fields.issubset(event):
        raise ValueError("Required event fields are missing")

    event_type = event["event_type"]
    file_path = event["file_path"]
    severity = event["severity"]

    if not isinstance(event_type, str) or not event_type.strip():
        raise ValueError("Invalid event type")

    if not isinstance(file_path, str) or not file_path.strip():
        raise ValueError("Invalid file path")

    if severity not in VALID_SEVERITIES:
        raise ValueError("Invalid event severity")

    event_data = json.dumps(
        dict(event),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False
    )

    with get_connection() as connection:

        connection.execute("BEGIN IMMEDIATE")

        row = connection.execute(
            """
            SELECT current_hash
            FROM audit_logs
            ORDER BY id DESC
            LIMIT 1
            """
        ).fetchone()

        previous_hash = (
            row["current_hash"]
            if row
            else GENESIS_HASH
        )

        if not _is_valid_hash(previous_hash):
            raise ValueError("Stored previous hash is invalid")

        current_hash = calculate_log_hash(
            event_data,
            previous_hash
        )

        cursor = connection.execute(
            """
            INSERT INTO audit_logs (
                event_type,
                file_path,
                severity,
                event_data,
                previous_hash,
                current_hash
            )
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                event_type,
                file_path,
                severity,
                event_data,
                previous_hash,
                current_hash
            )
        )

        return {
            "id": cursor.lastrowid,
            "event_type": event_type,
            "file_path": file_path,
            "severity": severity,
            "previous_hash": previous_hash,
            "current_hash": current_hash
        }
