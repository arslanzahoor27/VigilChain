
import os
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent

DATABASE_DIR = BASE_DIR / "database"
DATABASE_PATH = DATABASE_DIR / "vigilchain.db"

DEFAULT_PROTECTED_DIR = BASE_DIR / "protected"

CANARY_FILENAMES = (
    "passwords_backup.txt",
    "confidential_records.txt",
    "exam_paper_final.txt",
)

HASH_ALGORITHM = "sha256"
HASH_CHUNK_SIZE = 1024 * 1024

MONITOR_RECURSIVE = True
MONITOR_DEBOUNCE_SECONDS = 0.75

AUDIT_GENESIS_HASH = "0" * 64

LOG_LEVEL = os.getenv("VIGILCHAIN_LOG_LEVEL", "INFO").upper()

MAX_EVENT_PATH_LENGTH = 4096
