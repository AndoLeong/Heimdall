"""Deterministic JSON helpers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def dumps(payload: Any) -> str:
    """Serialize JSON with stable key order and a trailing newline."""
    return json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def dump_file(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(dumps(payload), encoding="utf-8")


def load_file(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))
