import os
from pathlib import Path

from core.hasher import calculate_file_hash
from core.baseline import get_baseline, get_baseline_hash
from core.canary import is_canary_file
from core.severity import classify_event


SUPPORTED_EVENTS = {"created", "modified", "deleted"}


def _resolve_baseline_hash(resolved_path: Path) -> str | None:
    """Finds baseline hash reliably on Windows regardless of drive-letter casing."""
    direct = get_baseline_hash(resolved_path)
    if direct is not None:
        return direct

    target_norm = os.path.normcase(os.path.normpath(str(resolved_path)))
    for record in get_baseline():
        rec_norm = os.path.normcase(os.path.normpath(str(record["file_path"])))
        if rec_norm == target_norm:
            return record["file_hash"]

    return None


def detect_file_event(
    event_type: str,
    file_path: str | Path,
    protected_folder: str | Path
) -> dict:

    if not isinstance(event_type, str):
        raise TypeError("Event type must be a string")

    event_type = event_type.strip().lower()

    if event_type not in SUPPORTED_EVENTS:
        raise ValueError(f"Unsupported event type: {event_type}")

    folder = Path(protected_folder).expanduser().resolve(strict=True)

    if not folder.is_dir():
        raise NotADirectoryError(f"Invalid protected folder: {folder}")

    path = Path(file_path).expanduser()

    if path.is_symlink():
        return {
            "detected": False,
            "reason": "Symbolic links are not monitored"
        }

    try:
        resolved_path = path.resolve(strict=False)
        resolved_path.relative_to(folder)
    except (ValueError, OSError, RuntimeError):
        raise ValueError("File is outside the protected folder")

    if resolved_path == folder:
        raise ValueError("Protected folder itself is not a file")

    if resolved_path.is_symlink():
        return {
            "detected": False,
            "reason": "Symbolic links are not monitored"
        }

    canary = is_canary_file(resolved_path, folder)
    baseline_hash = _resolve_baseline_hash(resolved_path)

    if event_type == "deleted":
        if canary:
            severity = classify_event(
                "deleted",
                is_canary=True
            )
        elif baseline_hash is not None:
            severity = classify_event(
                "deleted",
                is_protected=True
            )
        else:
            return {
                "detected": False,
                "reason": "Deleted file was not registered in the baseline"
            }

        return {
            "detected": True,
            "event_type": "deleted",
            "file_path": str(resolved_path),
            "is_canary": canary,
            "severity": severity.value,
            "previous_hash": baseline_hash,
            "current_hash": None
        }

    if not resolved_path.exists() or not resolved_path.is_file():
        return {
            "detected": False,
            "reason": "File does not exist or is not a regular file"
        }

    current_hash = calculate_file_hash(resolved_path)

    if canary:
        if baseline_hash is None:
            if event_type == "created":
                severity = classify_event(
                    "created",
                    is_protected=False
                )
            else:
                severity = classify_event(
                    "modified",
                    is_canary=True
                )

            return {
                "detected": True,
                "event_type": event_type,
                "file_path": str(resolved_path),
                "is_canary": True,
                "severity": severity.value,
                "previous_hash": None,
                "current_hash": current_hash
            }

        if current_hash != baseline_hash:
            severity = classify_event(
                "modified",
                is_canary=True
            )

            return {
                "detected": True,
                "event_type": "modified",
                "file_path": str(resolved_path),
                "is_canary": True,
                "severity": severity.value,
                "previous_hash": baseline_hash,
                "current_hash": current_hash
            }

        return {
            "detected": False,
            "reason": "Canary content matches the trusted baseline"
        }

    if baseline_hash is None:
        severity = classify_event(
            "created",
            is_protected=False
        )

        return {
            "detected": True,
            "event_type": event_type,
            "file_path": str(resolved_path),
            "is_canary": False,
            "severity": severity.value,
            "previous_hash": None,
            "current_hash": current_hash
        }

    if current_hash != baseline_hash:
        severity = classify_event(
            "modified",
            is_protected=True
        )

        return {
            "detected": True,
            "event_type": "modified",
            "file_path": str(resolved_path),
            "is_canary": False,
            "severity": severity.value,
            "previous_hash": baseline_hash,
            "current_hash": current_hash
        }

    return {
        "detected": False,
        "reason": "No content change detected"
    }