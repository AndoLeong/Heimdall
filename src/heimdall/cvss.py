"""Parse CVSS v3.x and v4.0 vectors into plain-English attack angles."""

from __future__ import annotations

from heimdall.models import AttackAngle

_V3_ENTRY = {
    "N": "Remote over network",
    "A": "Adjacent network",
    "L": "Local access",
    "P": "Physical",
}
_V3_COMPLEXITY = {"L": "low attack complexity", "H": "high attack complexity"}
_V3_PRIVILEGE = {
    "N": "unauthenticated",
    "L": "authenticated",
    "H": "authenticated/admin",
}
_V3_UI = {"N": "no user interaction", "R": "user interaction required"}
_IMPACT_LABEL = {
    "C": "Confidentiality/data leak",
    "I": "Integrity/tampering or code execution",
    "A": "Availability/DoS",
}


def parse_vector(vector: str | None) -> dict[str, str]:
    if not vector:
        return {}
    parts = [p for p in vector.strip().split("/") if p]
    metrics: dict[str, str] = {}
    for part in parts:
        if ":" not in part:
            continue
        key, value = part.split(":", 1)
        metrics[key.upper()] = value.upper()
    return metrics


def cvss_version(vector: str | None, metrics: dict[str, str]) -> str | None:
    if not vector:
        return None
    upper = vector.upper()
    if upper.startswith("CVSS:4"):
        return "4.0"
    if upper.startswith("CVSS:3.1"):
        return "3.1"
    if upper.startswith("CVSS:3.0") or upper.startswith("CVSS:3"):
        return "3.0"
    if "AV" in metrics and "C" in metrics:
        return "3.1"
    if "AV" in metrics and "VC" in metrics:
        return "4.0"
    return None


def _impact_from_cia(conf: str | None, integ: str | None, avail: str | None) -> str:
    labels: list[str] = []
    if conf and conf != "N":
        labels.append(_IMPACT_LABEL["C"])
    if integ and integ != "N":
        labels.append(_IMPACT_LABEL["I"])
    if avail and avail != "N":
        labels.append(_IMPACT_LABEL["A"])
    if not labels:
        return "No direct confidentiality, integrity, or availability impact stated"
    return "; ".join(labels)


def translate_cvss(vector: str | None) -> AttackAngle:
    """Translate a CVSS vector into entry point, preconditions, and impact."""
    metrics = parse_vector(vector)
    version = cvss_version(vector, metrics)
    if not metrics or "AV" not in metrics:
        return AttackAngle(
            entry_point="Unknown (no CVSS vector)",
            preconditions="Unknown preconditions",
            impact="See advisory summary",
            vector=vector,
            version=version,
        )

    entry = _V3_ENTRY.get(metrics["AV"], "Unknown entry point")
    complexity = _V3_COMPLEXITY.get(metrics.get("AC", ""), "unknown attack complexity")
    privilege = _V3_PRIVILEGE.get(metrics.get("PR", ""), "unknown privilege requirement")

    if version == "4.0":
        ui_map = {
            "N": "no user interaction",
            "P": "passive user interaction required",
            "A": "active user interaction required",
        }
        interaction = ui_map.get(metrics.get("UI", ""), "unknown user interaction")
        attack_req = metrics.get("AT")
        extra = ""
        if attack_req == "P":
            extra = "; specific attack requirements must be present"
        elif attack_req == "N":
            extra = "; no additional attack requirements"
        preconditions = f"{privilege}; {interaction}; {complexity}{extra}"
        impact = _impact_from_cia(
            metrics.get("VC") or metrics.get("SC"),
            metrics.get("VI") or metrics.get("SI"),
            metrics.get("VA") or metrics.get("SA"),
        )
        subsequent = _impact_from_cia(metrics.get("SC"), metrics.get("SI"), metrics.get("SA"))
        if subsequent and subsequent != impact and "No direct" not in subsequent:
            impact = f"{impact}. Subsequent system: {subsequent}"
    else:
        interaction = _V3_UI.get(metrics.get("UI", ""), "unknown user interaction")
        scope = metrics.get("S")
        scope_note = ""
        if scope == "C":
            scope_note = "; scope changed (can affect other components)"
        elif scope == "U":
            scope_note = "; scope unchanged"
        preconditions = f"{privilege}; {interaction}; {complexity}{scope_note}"
        impact = _impact_from_cia(metrics.get("C"), metrics.get("I"), metrics.get("A"))

    return AttackAngle(
        entry_point=entry,
        preconditions=preconditions,
        impact=impact,
        vector=vector,
        version=version,
    )
