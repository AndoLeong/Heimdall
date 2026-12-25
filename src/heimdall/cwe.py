"""Deterministic CWE to plain-English exploitability mapping."""

from __future__ import annotations

CWE_MECHANISMS: dict[str, str] = {
    "CWE-20": "Improper input validation lets crafted data reach sensitive logic.",
    "CWE-22": "Path traversal lets an attacker read or write files outside the intended directory.",
    "CWE-77": "Command injection lets an attacker run operating-system commands.",
    "CWE-78": "OS command injection lets an attacker execute arbitrary shell commands.",
    "CWE-79": "Cross-site scripting lets an attacker run script in another user's browser session.",
    "CWE-89": "SQL injection lets an attacker read or modify database contents.",
    "CWE-94": "Code injection lets an attacker execute attacker-controlled code in process.",
    "CWE-119": "Memory corruption can overwrite buffers and lead to code execution or a crash.",
    "CWE-120": "Classic buffer overflow can overwrite adjacent memory and hijack control flow.",
    "CWE-125": "Out-of-bounds read can leak memory contents, including secrets.",
    "CWE-190": "Integer overflow can wrap sizes and lead to undersized allocations or logic bugs.",
    "CWE-200": "Information exposure leaks sensitive data to unauthorized parties.",
    "CWE-269": "Improper privilege management can let a lower-privileged user gain higher rights.",
    "CWE-287": "Improper authentication can let an attacker impersonate a legitimate user.",
    "CWE-306": "Missing authentication for a critical function exposes it to anonymous callers.",
    "CWE-352": "Cross-site request forgery tricks a browser into submitting authenticated actions.",
    "CWE-400": "Uncontrolled resource consumption can exhaust CPU, memory, or disk and cause DoS.",
    "CWE-434": "Unrestricted file upload can place executable or malicious content on the server.",
    "CWE-502": "Deserialization of untrusted data can instantiate gadgets and execute code.",
    "CWE-611": "XML external entity processing can read local files or trigger SSRF.",
    "CWE-787": "Out-of-bounds write can corrupt memory and often leads to code execution.",
    "CWE-798": "Hard-coded credentials give anyone who finds them authenticated access.",
    "CWE-862": "Missing authorization lets callers perform actions they should not be allowed to.",
    "CWE-863": "Incorrect authorization checks grant access based on a flawed decision.",
    "CWE-918": "Server-side request forgery makes the server fetch attacker-chosen URLs.",
}


def normalize_cwe(cwe_id: str) -> str:
    raw = cwe_id.strip().upper()
    if raw.startswith("CWE-"):
        return raw
    if raw.isdigit():
        return f"CWE-{raw}"
    return raw


def exploitability_for(cwe_ids: list[str], advisory_summary: str) -> str:
    """Return a deterministic exploitability sentence for the given CWEs."""
    mechanisms: list[str] = []
    seen: set[str] = set()
    for raw in cwe_ids:
        cwe = normalize_cwe(raw)
        if cwe in seen:
            continue
        seen.add(cwe)
        mapped = CWE_MECHANISMS.get(cwe)
        if mapped:
            mechanisms.append(f"{cwe}: {mapped}")
    if mechanisms:
        return " ".join(mechanisms)
    summary = advisory_summary.strip()
    if summary:
        return f"No curated CWE mapping; advisory summary: {summary}"
    return "No curated CWE mapping and no advisory summary available."
