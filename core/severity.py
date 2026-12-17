
from enum import Enum


class Severity(str, Enum):
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


def classify_event(
    event_type: str,
    is_canary: bool = False,
    is_protected: bool = True
) -> Severity:

    if not isinstance(event_type, str):
        raise TypeError("Event type must be a string")

    event = event_type.strip().lower()

    if event not in {"created", "modified", "deleted"}:
        raise ValueError(f"Unsupported event type: {event_type}")

    if is_canary and event in {"modified", "deleted"}:
        return Severity.CRITICAL

    if event == "created":
        return Severity.LOW

    if event == "modified" and is_protected:
        return Severity.MEDIUM

    if event == "deleted" and is_protected:
        return Severity.HIGH

    return Severity.LOW
