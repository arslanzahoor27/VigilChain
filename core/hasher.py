
import hashlib
from pathlib import Path


def calculate_file_hash(file_path: str | Path) -> str:
    """
    Calculate the SHA-256 hash of a file.

    Args:
        file_path: Path of the file to hash.

    Returns:
        SHA-256 hash as a 64-character hexadecimal string.

    Raises:
        FileNotFoundError: If the file does not exist.
        IsADirectoryError: If the given path is a directory.
        PermissionError: If the file cannot be accessed.
        OSError: If another file-reading error occurs.
    """

    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"File not found: {path}")

    if not path.is_file():
        raise IsADirectoryError(f"Not a file: {path}")

    sha256 = hashlib.sha256()

    try:
        with path.open("rb") as file:
            while chunk := file.read(1024 * 1024):
                sha256.update(chunk)

    except OSError:
        raise

    return sha256.hexdigest()
