
import os

from pathlib import Path

from core.hasher import calculate_file_hash
from database.db import get_connection


def create_baseline(folder_path: str | Path) -> int:

    folder = Path(folder_path).expanduser().resolve(strict=True)

    if not folder.is_dir():
        raise NotADirectoryError(
            f"Invalid folder: {folder}"
        )

    files_processed = 0

    with get_connection() as connection:

        existing = connection.execute(
            "SELECT COUNT(*) AS total FROM file_baselines"
        ).fetchone()

        if existing["total"] > 0:
            raise RuntimeError(
                "A baseline already exists. Refusing to overwrite trusted hashes."
            )

        for file_path in sorted(folder.rglob("*")):

            if file_path.is_symlink() or not file_path.is_file():
                continue

            resolved_path = file_path.resolve(strict=True)

            try:
                resolved_path.relative_to(folder)
            except ValueError:
                continue

            try:
                before = resolved_path.stat()
                file_hash = calculate_file_hash(resolved_path)
                after = resolved_path.stat()

            except OSError:
                raise

            if (
                before.st_size != after.st_size
                or before.st_mtime_ns != after.st_mtime_ns
                or before.st_ino != after.st_ino
            ):
                raise RuntimeError(
                    f"File changed while creating baseline: {resolved_path}"
                )

            connection.execute(
                """
                INSERT INTO file_baselines (
                    file_path,
                    file_hash
                )
                VALUES (?, ?)
                """,
                (
                    str(resolved_path),
                    file_hash
                )
            )

            files_processed += 1

    return files_processed


def get_baseline() -> list[dict]:

    with get_connection() as connection:

        rows = connection.execute(
            """
            SELECT
                id,
                file_path,
                file_hash,
                created_at,
                updated_at
            FROM file_baselines
            ORDER BY file_path
            """
        ).fetchall()

    return [dict(row) for row in rows]


def get_baseline_hash(file_path: str | Path) -> str | None:

    absolute_path = str(
        Path(file_path).expanduser().resolve(strict=False)
    )

    with get_connection() as connection:

        row = connection.execute(
            """
            SELECT file_hash
            FROM file_baselines
            WHERE file_path = ?
            """,
            (absolute_path,)
        ).fetchone()

    return row["file_hash"] if row else None


def remove_from_baseline(file_path: str | Path) -> bool:

    absolute_path = str(
        Path(file_path).expanduser().resolve(strict=False)
    )

    with get_connection() as connection:

        cursor = connection.execute(
            """
            DELETE FROM file_baselines
            WHERE file_path = ?
            """,
            (absolute_path,)
        )

        return cursor.rowcount > 0
