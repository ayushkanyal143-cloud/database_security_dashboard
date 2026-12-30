"""Load and save local JSON stores.

Malformed files are moved aside when possible and replaced with the built-in
recorded lab data so the classroom demo can still open.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from config import write_json


def load_json_file(path: Path, default: Any) -> tuple[Any, str | None]:
    """Load JSON. On failure, return a copy of the default and a friendly warning."""
    if not path.exists():
        try:
            write_json(path, default)
            return _copy(default), None
        except OSError:
            return _copy(default), (
                f"{path.name} is missing and could not be created. "
                "Built-in recorded lab data is being used for this session."
            )
    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        _park_corrupt_file(path)
        try:
            write_json(path, default)
        except OSError:
            pass
        return _copy(default), (
            f"{path.name} was not valid JSON. Built-in recorded lab data has been loaded."
        )
    except OSError:
        return _copy(default), (
            f"{path.name} could not be read. Built-in recorded lab data is being used for this session."
        )
    if not isinstance(loaded, type(default)):
        _park_corrupt_file(path)
        try:
            write_json(path, default)
        except OSError:
            pass
        return _copy(default), (
            f"{path.name} did not contain the expected structure. Built-in recorded lab data has been loaded."
        )
    return loaded, None


def save_json_file(path: Path, payload: Any) -> str | None:
    """Save JSON. Return a friendly error message, or None on success."""
    try:
        write_json(path, payload)
    except OSError:
        return f"Could not save {path.name}. Check that the folder is writable."
    return None


def _park_corrupt_file(path: Path) -> None:
    backup = path.with_name(path.name + ".corrupt.bak")
    try:
        if backup.exists():
            backup.unlink()
        shutil.move(str(path), str(backup))
    except OSError:
        return


def _copy(value: Any) -> Any:
    return json.loads(json.dumps(value))


def next_evidence_id(rows: list[dict[str, Any]]) -> str:
    """Allocate E-16, E-17, ... so seed evidence IDs stay stable."""
    highest = 0
    for row in rows:
        text = str(row.get("id", ""))
        if not text.startswith("E-"):
            continue
        try:
            highest = max(highest, int(text.split("-", 1)[1]))
        except ValueError:
            continue
    return f"E-{highest + 1:02d}"
