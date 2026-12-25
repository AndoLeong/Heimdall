"""Deterministic version parsing and comparison for proposed fixes."""

from __future__ import annotations

import re

_TOKEN = re.compile(r"\d+|[A-Za-z]+")


def strip_v_prefix(version: str) -> str:
    text = version.strip()
    if len(text) >= 2 and text[0] in {"v", "V"} and text[1].isdigit():
        return text[1:]
    return text


def parse_fixed_candidates(fixed: str | None) -> list[str]:
    if not fixed:
        return []
    parts = [part.strip() for part in fixed.split(",")]
    return [part for part in parts if part]


def _split_core_pre(version: str) -> tuple[str, str]:
    text = strip_v_prefix(version).split("+", 1)[0]
    if "-" in text:
        core, pre = text.split("-", 1)
        return core, pre
    return text, ""


VersionKey = tuple[
    tuple[tuple[int, int | str], ...],
    tuple[int, tuple[tuple[int, int | str], ...]],
]


def version_key(version: str) -> VersionKey:
    """Return a comparable key. Release versions sort after pre-releases."""
    core, pre = _split_core_pre(version)
    core_parts: list[tuple[int, int | str]] = []
    for raw in re.split(r"[._]", core):
        if not raw:
            continue
        match = re.fullmatch(r"(\d+)([A-Za-z].*)?", raw)
        if match:
            core_parts.append((0, int(match.group(1))))
            if match.group(2):
                core_parts.append((1, match.group(2).lower()))
            continue
        for token in _TOKEN.findall(raw):
            if token.isdigit():
                core_parts.append((0, int(token)))
            else:
                core_parts.append((1, token.lower()))
    while len(core_parts) < 3:
        core_parts.append((0, 0))
    if not pre:
        pre_key: tuple[int, tuple[tuple[int, int | str], ...]] = (1, ())
    else:
        pre_tokens: list[tuple[int, int | str]] = []
        for token in _TOKEN.findall(pre):
            if token.isdigit():
                pre_tokens.append((0, int(token)))
            else:
                pre_tokens.append((1, token.lower()))
        pre_key = (0, tuple(pre_tokens))
    return tuple(core_parts), pre_key


def compare_versions(left: str, right: str) -> int:
    left_key = version_key(left)
    right_key = version_key(right)
    if left_key < right_key:
        return -1
    if left_key > right_key:
        return 1
    return 0


def max_version(versions: list[str]) -> str | None:
    cleaned = [item.strip() for item in versions if item and item.strip()]
    if not cleaned:
        return None
    winner = cleaned[0]
    for candidate in cleaned[1:]:
        if compare_versions(candidate, winner) > 0:
            winner = candidate
    return winner


def min_version(versions: list[str]) -> str | None:
    cleaned = [item.strip() for item in versions if item and item.strip()]
    if not cleaned:
        return None
    winner = cleaned[0]
    for candidate in cleaned[1:]:
        if compare_versions(candidate, winner) < 0:
            winner = candidate
    return winner


def minimum_safe_version(installed: str | None, fixed: str | None) -> str | None:
    """Pick the lowest listed fix that is still newer than the installed version."""
    candidates = parse_fixed_candidates(fixed)
    if not candidates:
        return None
    if not installed:
        return min_version(candidates)
    newer = [item for item in candidates if compare_versions(item, installed) > 0]
    if newer:
        return min_version(newer)
    return max_version(candidates)


def highest_required_version(installed: str | None, fixed_specs: list[str | None]) -> str | None:
    safes: list[str] = []
    for spec in fixed_specs:
        chosen = minimum_safe_version(installed, spec)
        if chosen:
            safes.append(chosen)
    return max_version(safes)


def with_go_v_prefix(version: str) -> str:
    text = version.strip()
    if text.startswith(("v", "V")) and len(text) > 1 and text[1].isdigit():
        return "v" + text[1:]
    if text[:1].isdigit():
        return f"v{text}"
    return text
