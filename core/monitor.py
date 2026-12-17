import logging
import os
import threading
import time

from pathlib import Path

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from core.baseline import get_baseline, get_baseline_hash
from core.detector import detect_file_event
from security.audit_logger import append_audit_event


logger = logging.getLogger("vigilchain.monitor")

IGNORED_SUFFIXES = (".tmp", ".swp", ".swx", ".crdownload", ".part")


def lookup_baseline_hash_safe(path: Path) -> str | None:
    """Finds baseline hash reliably on Windows regardless of path casing or slash style."""
    direct = get_baseline_hash(path)
    if direct is not None:
        return direct

    target_norm = os.path.normcase(os.path.normpath(str(path)))
    for record in get_baseline():
        rec_norm = os.path.normcase(os.path.normpath(str(record["file_path"])))
        if rec_norm == target_norm:
            return record["file_hash"]

    return None


class VigilChainEventHandler(FileSystemEventHandler):

    def __init__(
        self,
        protected_folder: Path,
        debounce_seconds: float = 0.75
    ):
        super().__init__()

        if debounce_seconds < 0:
            raise ValueError("Debounce time cannot be negative")

        self.protected_folder = protected_folder.resolve(strict=True)
        self.debounce_seconds = debounce_seconds
        self.pending_events = {}
        self.lock = threading.RLock()
        self.active = True

    def on_created(self, event):
        if not event.is_directory:
            self._schedule(event.src_path)

    def on_modified(self, event):
        if not event.is_directory:
            self._schedule(event.src_path)

    def on_deleted(self, event):
        if not event.is_directory:
            self._schedule(event.src_path)

    def on_moved(self, event):
        if event.is_directory:
            return

        self._schedule(event.src_path)
        self._schedule(event.dest_path)

    def _schedule(self, file_path: str):

        path = Path(file_path)

        if path.name.startswith("~$") or path.suffix.lower() in IGNORED_SUFFIXES:
            return

        if path.is_symlink():
            return

        try:
            resolved_path = path.resolve(strict=False)
            resolved_path.relative_to(self.protected_folder)
        except (ValueError, OSError, RuntimeError):
            return

        if resolved_path == self.protected_folder:
            return

        key = os.path.normcase(str(resolved_path))

        with self.lock:

            if not self.active:
                return

            previous_timer = self.pending_events.pop(key, None)

            if previous_timer is not None:
                previous_timer.cancel()

            timer = threading.Timer(
                self.debounce_seconds,
                self._process,
                args=(resolved_path, key)
            )

            timer.daemon = True
            self.pending_events[key] = timer
            timer.start()

    def _process(self, path: Path, key: str):

        with self.lock:

            current_timer = self.pending_events.get(key)

            if current_timer is None:
                return

            self.pending_events.pop(key, None)

            if not self.active:
                return

        # Retry up to 3 times if Windows editor still holds a brief write lock
        for attempt in range(3):
            try:
                if path.is_symlink():
                    return

                baseline_hash = lookup_baseline_hash_safe(path)

                if not path.exists():
                    event_type = "deleted"
                elif path.is_file():
                    event_type = "created" if baseline_hash is None else "modified"
                else:
                    return

                result = detect_file_event(
                    event_type=event_type,
                    file_path=path,
                    protected_folder=self.protected_folder
                )

                if not result.get("detected"):
                    logger.debug(
                        "Event ignored (%s): %s",
                        result.get("reason", "no change"),
                        path
                    )
                    return

                saved_event = append_audit_event(result)

                logger.info(
                    "Event recorded: %s | %s | %s",
                    saved_event["severity"],
                    saved_event["event_type"],
                    saved_event["file_path"]
                )
                return

            except PermissionError:
                if attempt < 2:
                    time.sleep(0.25)
                    continue
                logger.exception("File remained locked after retries: %s", path)

            except Exception:
                logger.exception(
                    "Failed to process filesystem event: %s",
                    path
                )
                return

    def shutdown(self):

        with self.lock:

            self.active = False

            timers = list(self.pending_events.values())
            self.pending_events.clear()

        for timer in timers:
            timer.cancel()


class VigilChainMonitor:

    def __init__(
        self,
        protected_folder: str | Path,
        recursive: bool = True,
        debounce_seconds: float = 0.75
    ):

        folder = Path(protected_folder).expanduser().resolve(
            strict=True
        )

        if not folder.is_dir():
            raise NotADirectoryError(
                f"Invalid protected folder: {folder}"
            )

        self.protected_folder = folder
        self.recursive = recursive

        self.handler = VigilChainEventHandler(
            protected_folder=folder,
            debounce_seconds=debounce_seconds
        )

        self.observer = Observer()
        self._started = False
        self._stopped = False

    def start(self):

        if self._stopped:
            raise RuntimeError(
                "A stopped monitor instance cannot be restarted"
            )

        if self.observer.is_alive():
            return

        self.observer.schedule(
            self.handler,
            str(self.protected_folder),
            recursive=self.recursive
        )

        try:
            self.observer.start()
            self._started = True

            logger.info(
                "Monitoring started: %s",
                self.protected_folder
            )

        except Exception:
            self.handler.shutdown()
            self._stopped = True
            raise

    def stop(self):

        if self._stopped:
            return

        self.handler.shutdown()

        if self.observer.is_alive():
            self.observer.stop()
            self.observer.join()

        self._stopped = True

        logger.info(
            "Monitoring stopped: %s",
            self.protected_folder
        )

    @property
    def is_running(self) -> bool:
        return self.observer.is_alive()