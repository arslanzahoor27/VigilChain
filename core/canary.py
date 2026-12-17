
from pathlib import Path


CANARY_FILES = {
    "passwords_backup.txt": (
        "VIGILCHAIN CANARY FILE\n"
        "This is a decoy file. No real credentials are stored here.\n"
    ),
    "confidential_records.txt": (
        "VIGILCHAIN CANARY FILE\n"
        "This is a simulated confidential document.\n"
    ),
    "exam_paper_final.txt": (
        "VIGILCHAIN CANARY FILE\n"
        "This is a decoy examination document.\n"
    ),
}


def _validate_folder(folder_path: str | Path) -> Path:
    folder = Path(folder_path).expanduser().resolve(strict=True)

    if not folder.is_dir():
        raise NotADirectoryError(
            f"Target path is not a directory: {folder}"
        )

    return folder


def create_canary_files(folder_path: str | Path) -> list[Path]:
    folder = _validate_folder(folder_path)
    created_files = []

    for filename, content in CANARY_FILES.items():
        canary_path = folder / filename

        try:
            with canary_path.open(
                mode="x",
                encoding="utf-8",
                newline="\n"
            ) as file:
                file.write(content)

            created_files.append(canary_path)

        except FileExistsError:
            continue

        except OSError:
            try:
                if canary_path.is_file() and not canary_path.is_symlink():
                    canary_path.unlink()
            except OSError:
                pass

            raise

    return created_files


def get_canary_paths(folder_path: str | Path) -> list[Path]:
    folder = _validate_folder(folder_path)
    canary_paths = []

    for filename in CANARY_FILES:
        canary_path = folder / filename

        if canary_path.is_symlink():
            continue

        if canary_path.is_file():
            canary_paths.append(canary_path)

    return canary_paths


def is_canary_file(
    file_path: str | Path,
    folder_path: str | Path
) -> bool:
    folder = _validate_folder(folder_path)
    candidate = Path(file_path).expanduser()

    if candidate.is_symlink():
        return False

    if candidate.name not in CANARY_FILES:
        return False

    try:
        resolved_parent = candidate.parent.resolve(strict=True)
    except (FileNotFoundError, OSError, RuntimeError):
        return False

    if resolved_parent != folder:
        return False

    if candidate.exists() and not candidate.is_file():
        return False

    return True
