"""Hilfen für Module, die Dateien schreiben (lokal). Sicherung vor dem
Überschreiben und atomares Schreiben mit engen Rechten."""

import os
import shutil
from datetime import datetime, timezone
from pathlib import Path


def write_private(path: Path, data: bytes, mode: int = 0o600) -> None:
    """Schreibt eine Datei atomar: erst unter temporärem Namen, dann umbenennen.

    So gibt es nie eine halb geschriebene Datei, und die Rechte stimmen von
    Anfang an (Standard: nur der Eigentümer darf lesen).
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.neu")
    tmp.unlink(missing_ok=True)  # Rest eines abgebrochenen Laufs (auch ein Symlink) wird nicht weiterbenutzt
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as f:
        f.write(data)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


def backup_files(paths: list[Path], backup_root: Path) -> dict:
    """Sichert vorhandene Dateien in einen neuen Ordner unter backup_root.

    Gibt die Angaben für restore_files() zurück: welche Dateien gesichert
    wurden und welche vorher noch gar nicht existierten.
    """
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    target = backup_root / stamp
    saved, missing = {}, []
    for path in paths:
        if path.exists():
            target.mkdir(parents=True, exist_ok=True, mode=0o700)
            copy = target / path.name
            shutil.copy2(path, copy)
            saved[str(path)] = str(copy)
        else:
            missing.append(str(path))
    return {"saved": saved, "missing": missing}


def restore_files(backup: dict) -> list[str]:
    """Stellt den mit backup_files() gesicherten Stand wieder her."""
    steps = []
    for original, copy in backup.get("saved", {}).items():
        shutil.copy2(copy, original)
        steps.append(f"wiederhergestellt: {original}")
    for original in backup.get("missing", []):
        path = Path(original)
        if path.exists():
            path.unlink()
            steps.append(f"entfernt (gab es vorher nicht): {original}")
    return steps
