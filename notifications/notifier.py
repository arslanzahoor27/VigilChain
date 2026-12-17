
import logging

from collections.abc import Mapping
from typing import Any, Protocol


logger = logging.getLogger("vigilchain.notifications")


class NotificationChannel(Protocol):

    def send(self, event: Mapping[str, Any]) -> None:
        ...


class ConsoleNotifier:

    def send(self, event: Mapping[str, Any]) -> None:

        severity = event.get("severity", "Low")
        event_type = event.get("event_type", "Unknown")
        file_path = event.get("file_path", "Unknown")

        message = (
            f"[{severity.upper()}] "
            f"{event_type.upper()} | {file_path}"
        )

        log_methods = {
            "Low": logger.info,
            "Medium": logger.warning,
            "High": logger.error,
            "Critical": logger.critical
        }

        log_method = log_methods.get(severity, logger.info)
        log_method(message)


class Notifier:

    def __init__(
        self,
        channels: list[NotificationChannel] | None = None
    ):
        self.channels = (
            [ConsoleNotifier()]
            if channels is None
            else list(channels)
        )

    def notify(self, event: Mapping[str, Any]) -> None:

        if not isinstance(event, Mapping):
            raise TypeError("Notification event must be a mapping")

        for channel in self.channels:

            try:
                channel.send(event)

            except Exception:
                logger.exception(
                    "Notification channel failed: %s",
                    type(channel).__name__
                )


notifier = Notifier()
