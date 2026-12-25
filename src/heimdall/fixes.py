"""Deterministic proposed code fixes. Reads /src only; writes reports under /out."""

from __future__ import annotations

import difflib
import json
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from heimdall.difficulty import is_major_bump
from heimdall.downloads import is_dockerfile
from heimdall.models import (
    SEVERITY_RANK,
    Finding,
    ProposalKind,
    ProposalStatus,
    finding_sort_key,
)
from heimdall.versions import (
    compare_versions,
    highest_required_version,
    strip_v_prefix,
    with_go_v_prefix,
)

LOCKFILE_TO_MANIFEST = {
    "package-lock.json": "package.json",
    "yarn.lock": "package.json",
    "pnpm-lock.yaml": "package.json",
    "poetry.lock": "pyproject.toml",
    "go.sum": "go.mod",
}

_REQ_LINE = re.compile(
    r"^(?P<lead>\s*)(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)(?P<extras>\s*\[[^\]]*\])?(?P<rest>.*)$"
)
_PY_SPEC_OP = re.compile(r"(===|==|!=|~=|>=|<=|>|<)\s*([^,;\s]+)")
_HASH_MARK = re.compile(r"(--hash=|\\$)")
_GO_REQUIRE = re.compile(r"^(?P<lead>\s*)(?P<mod>[^\s]+)\s+(?P<ver>v?[0-9][^\s]*)(?P<rest>.*)$")
_FROM_LINE = re.compile(
    r"^(?P<lead>\s*FROM\s+(?:--platform=\S+\s+)?)(?P<image>\S+)(?P<rest>.*)$",
    re.IGNORECASE,
)
_USER_LINE = re.compile(r"^\s*USER\s+(\S+)", re.IGNORECASE)
_PROPERTY_REF = re.compile(r"\$\{([^}]+)\}")


@dataclass
class Proposal:
    proposal_id: str
    status: ProposalStatus
    kind: ProposalKind
    target_path: str
    finding_ids: list[str]
    cve_ids: list[str]
    titles: list[str]
    package_name: str | None
    installed_version: str | None
    fixed_version: str | None
    severity: str
    kev: bool
    difficulty: str
    rationale: str
    before: str | None = None
    after: str | None = None
    snippet_language: str = "diff"
    manual_reason: str | None = None
    follow_up: str | None = None
    patch_before: str | None = None
    patch_after: str | None = None


@dataclass
class ProposalBundle:
    proposals: list[Proposal] = field(default_factory=list)
    file_originals: dict[str, str] = field(default_factory=dict)
    file_updates: dict[str, str] = field(default_factory=dict)

    def counts(self) -> dict[str, int]:
        patched = sum(1 for item in self.proposals if item.status == "patched")
        snippet = sum(1 for item in self.proposals if item.status == "snippet-only")
        manual = sum(1 for item in self.proposals if item.status == "manual")
        return {
            "total": len(self.proposals),
            "patched": patched,
            "snippet_only": snippet,
            "manual": manual,
        }


def pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        try:
            return path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return None
    except OSError:
        return None


def _rel_parent(path: str) -> str:
    parent = str(Path(path).parent).replace("\\", "/")
    return "" if parent in {".", ""} else parent


def _join_rel(parent: str, name: str) -> str:
    return f"{parent}/{name}" if parent else name


def resolve_editable_path(src: Path, source_path: str) -> tuple[str | None, str | None]:
    raw = source_path.replace("\\", "/")
    if "!/" in raw:
        return None, "nested-archive"
    if raw.startswith("image:") or " -> " in raw:
        return None, "not-a-source-file"
    name = Path(raw).name
    lower = name.lower()
    if lower in LOCKFILE_TO_MANIFEST:
        sibling = _join_rel(_rel_parent(raw), LOCKFILE_TO_MANIFEST[lower])
        if (src / sibling).is_file():
            return sibling, None
        return None, "no-editable-manifest"
    if (src / raw).is_file():
        return raw, None
    return None, "missing-file"


def _highest_severity(findings: list[Finding]) -> str:
    best = "UNKNOWN"
    best_rank = 9
    for finding in findings:
        rank = SEVERITY_RANK.get(finding.severity.upper(), 9)
        if rank < best_rank:
            best_rank = rank
            best = finding.severity.upper()
    return best


def _difficulty_rank(value: str) -> int:
    return {"High": 0, "Medium": 1, "Low": 2}.get(value, 3)


def _highest_difficulty(findings: list[Finding]) -> str:
    best = "Low"
    best_rank = 3
    for finding in findings:
        rank = _difficulty_rank(finding.fix_difficulty)
        if rank < best_rank:
            best_rank = rank
            best = finding.fix_difficulty
    return best


def _cve_ids(findings: list[Finding]) -> list[str]:
    ids = sorted({finding.cve_id for finding in findings if finding.cve_id})
    return ids


def _proposal_id(path: str, package: str | None, suffix: str) -> str:
    ident = package or suffix
    return f"fix|{path}|{ident}|{suffix}"


def _newline_of(text: str) -> str:
    return "\r\n" if "\r\n" in text else "\n"


def _split_keep(text: str) -> list[str]:
    return text.splitlines(keepends=True)


def _line_ending(line: str) -> str:
    if line.endswith("\r\n"):
        return "\r\n"
    if line.endswith("\n"):
        return "\n"
    return ""


def _replace_unique_line(text: str, old_line: str, new_line: str) -> str | None:
    lines = _split_keep(text)
    matches = [
        idx for idx, line in enumerate(lines) if line.rstrip("\r\n") == old_line.rstrip("\r\n")
    ]
    if len(matches) != 1:
        return None
    idx = matches[0]
    ending = _line_ending(lines[idx]) or _newline_of(text)
    lines[idx] = new_line.rstrip("\r\n") + ending
    return "".join(lines)


def _detect_json_indent(text: str) -> str:
    for line in text.splitlines():
        if line.startswith("\t"):
            return "\t"
        match = re.match(r"^( +)\S", line)
        if match:
            return match.group(1)
    return "  "


def _npm_rewrite_spec(current: str, fixed: str) -> str | None:
    spec = current.strip()
    version = strip_v_prefix(fixed)
    if spec.startswith("^"):
        return f"^{version}"
    if spec.startswith("~"):
        return f"~{version}"
    if spec.startswith(">="):
        return f">={version}"
    if spec.startswith("="):
        return version
    if re.fullmatch(r"v?\d[\w.+-]*", spec):
        return version
    return None


def _bump_python_requirement(line: str, package: str, fixed: str) -> str | None:
    stripped = line.strip()
    if not stripped or stripped.startswith("#") or stripped.startswith("-"):
        return None
    if _HASH_MARK.search(line):
        return None
    match = _REQ_LINE.match(line.rstrip("\r\n"))
    if not match:
        return None
    if pep503(match.group("name")) != pep503(package):
        return None
    rest = match.group("rest")
    comment = ""
    marker = ""
    body = rest
    if "#" in body:
        body, comment_body = body.split("#", 1)
        comment = "#" + comment_body
    if ";" in body:
        body, marker_body = body.split(";", 1)
        marker = ";" + marker_body
    spec = body.strip()
    if not spec:
        return None
    ops = list(_PY_SPEC_OP.finditer(spec))
    if not ops:
        return None
    new_spec = spec
    replaced = False
    for op_match in ops:
        op = op_match.group(1)
        current = op_match.group(2)
        if op in {"==", "===", "~=", ">=", ">"}:
            if op in {">=", ">"} and compare_versions(fixed, current) <= 0:
                continue
            token = op_match.group(0)
            replacement = token.replace(current, fixed, 1)
            new_spec = new_spec.replace(token, replacement, 1)
            replaced = True
        elif op in {"<", "<="} and compare_versions(fixed, current) >= 0:
            return None
    if not replaced:
        return None
    extras = match.group("extras") or ""
    gap = body[: len(body) - len(body.lstrip())]
    rebuilt = f"{match.group('lead')}{match.group('name')}{extras}{gap}{new_spec}"
    if marker:
        rebuilt += marker
    if comment:
        rebuilt = rebuilt.rstrip() + "  " + comment.lstrip()
    return rebuilt


def _python_requirement_matches(text: str, package: str) -> list[str]:
    matches: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
            continue
        match = _REQ_LINE.match(line)
        if match and pep503(match.group("name")) == pep503(package):
            matches.append(line)
    return matches


def _bump_requirements_file(text: str, package: str, fixed: str) -> tuple[str, str, str] | None:
    matches = _python_requirement_matches(text, package)
    if len(matches) != 1:
        return None
    old = matches[0]
    new = _bump_python_requirement(old, package, strip_v_prefix(fixed))
    if not new or new == old:
        return None
    updated = _replace_unique_line(text, old, new)
    if updated is None:
        return None
    return old, new, updated


def _quoted_requirement_matches(text: str, package: str) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for match in re.finditer(r'(["\'])([^"\']+)\1', text):
        inner = match.group(2)
        req = _REQ_LINE.match(inner)
        if req and pep503(req.group("name")) == pep503(package):
            found.append((match.group(0), inner))
    return found


def _bump_pyproject(text: str, package: str, fixed: str) -> tuple[str, str, str] | None:
    quoted = _quoted_requirement_matches(text, package)
    poetry = []
    poetry_re = re.compile(
        rf'^(\s*{re.escape(package)}\s*=\s*)(["\'])([^"\']+)\2(.*)$',
        re.IGNORECASE | re.MULTILINE,
    )
    # Poetry keys are not always PEP 503-normalized; also scan case-insensitively.
    for line in text.splitlines():
        stripped = line.strip()
        if "=" not in stripped or stripped.startswith("#"):
            continue
        key = stripped.split("=", 1)[0].strip().strip("\"'")
        if (
            pep503(key) == pep503(package)
            and not stripped.startswith("[")
            and not stripped.startswith(('"', "'"))
        ):
            poetry.append(line)
    if len(quoted) == 1 and not poetry:
        old_quoted, inner = quoted[0]
        new_inner = _bump_python_requirement(inner, package, strip_v_prefix(fixed))
        if not new_inner:
            return None
        quote = old_quoted[0]
        new_quoted = f"{quote}{new_inner}{quote}"
        if text.count(old_quoted) != 1:
            return None
        return old_quoted, new_quoted, text.replace(old_quoted, new_quoted, 1)
    if len(poetry) == 1 and not quoted:
        old = poetry[0]
        match = poetry_re.match(old)
        if not match:
            # Fall back to a generic quoted version on the poetry line.
            value_match = re.search(r'(["\'])([^"\']+)\1', old)
            if not value_match:
                table = re.search(r'version\s*=\s*(["\'])([^"\']+)\1', old)
                if not table:
                    return None
                current = table.group(2)
                rewritten = _rewrite_poetry_version(current, strip_v_prefix(fixed))
                if not rewritten:
                    return None
                new = old.replace(current, rewritten, 1)
            else:
                current = value_match.group(2)
                rewritten = _rewrite_poetry_version(current, strip_v_prefix(fixed))
                if not rewritten:
                    return None
                new = old.replace(current, rewritten, 1)
        else:
            current = match.group(3)
            rewritten = _rewrite_poetry_version(current, strip_v_prefix(fixed))
            if not rewritten:
                return None
            new = old.replace(current, rewritten, 1)
        updated = _replace_unique_line(text, old, new)
        if updated is None:
            return None
        return old, new, updated
    if len(quoted) + len(poetry) != 1:
        return None
    return None


def _rewrite_poetry_version(current: str, fixed: str) -> str | None:
    spec = current.strip()
    if spec.startswith("^"):
        return f"^{fixed}"
    if spec.startswith("~"):
        return f"~{fixed}"
    if spec.startswith(">="):
        return f">={fixed}"
    if spec.startswith("=="):
        return f"=={fixed}"
    if re.fullmatch(r"\d[\w.+-]*", spec):
        return fixed
    return None


def _package_json_sections(data: dict[str, object]) -> dict[str, str]:
    found: dict[str, str] = {}
    for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        block = data.get(section)
        if isinstance(block, dict):
            for name, spec in block.items():
                if isinstance(spec, str):
                    found[str(name)] = spec
    return found


def _replace_json_dep_spec(text: str, name: str, old_spec: str, new_spec: str) -> str | None:
    pattern = re.compile(rf'("{re.escape(name)}"\s*:\s*")({re.escape(old_spec)})(")')
    matches = list(pattern.finditer(text))
    if len(matches) != 1:
        return None
    return pattern.sub(rf"\g<1>{new_spec}\g<3>", text, count=1)


def _insert_or_update_overrides(text: str, package: str, fixed: str) -> str | None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    indent = _detect_json_indent(text)
    newline = _newline_of(text)
    overrides = data.get("overrides")
    if overrides is None:
        block_lines = [
            f'{indent}"overrides": {{',
            f'{indent}{indent}"{package}": "{fixed}"',
            f"{indent}}}",
        ]
        idx = text.rfind("}")
        if idx < 0:
            return None
        prefix = text[:idx].rstrip()
        suffix = text[idx:]
        needs_comma = not prefix.endswith("{") and not prefix.endswith(",")
        piece = ("," if needs_comma else "") + newline + newline.join(block_lines)
        updated = prefix + piece + newline + suffix
        try:
            parsed = json.loads(updated)
        except json.JSONDecodeError:
            return None
        block = parsed.get("overrides") if isinstance(parsed, dict) else None
        if not isinstance(block, dict) or block.get(package) != fixed:
            return None
        return updated
    if not isinstance(overrides, dict):
        return None
    current = overrides.get(package)
    if isinstance(current, str):
        return _replace_json_dep_spec(text, package, current, fixed)
    match = re.search(r'"overrides"\s*:\s*\{', text)
    if not match:
        return None
    insert_at = match.end()
    after = text[insert_at:]
    entry = f'{newline}{indent}{indent}"{package}": "{fixed}"'
    if after.lstrip().startswith("}"):
        close = after.find("}")
        if close < 0:
            return None
        updated = text[:insert_at] + entry + newline + indent + after[close:]
    else:
        updated = text[:insert_at] + entry + "," + text[insert_at:]
    try:
        parsed = json.loads(updated)
    except json.JSONDecodeError:
        return None
    block = parsed.get("overrides") if isinstance(parsed, dict) else None
    if not isinstance(block, dict) or block.get(package) != fixed:
        return None
    return updated


def _maven_blocks(text: str) -> list[tuple[int, int, str]]:
    blocks: list[tuple[int, int, str]] = []
    for match in re.finditer(r"<dependency>(.*?)</dependency>", text, re.DOTALL | re.IGNORECASE):
        blocks.append((match.start(), match.end(), match.group(0)))
    return blocks


def _xml_child(block: str, tag: str) -> str | None:
    match = re.search(rf"<{tag}>\s*([^<]+?)\s*</{tag}>", block, re.IGNORECASE)
    if not match:
        return None
    return match.group(1).strip()


def _split_maven_name(package: str) -> tuple[str | None, str]:
    if ":" in package:
        group, artifact = package.split(":", 1)
        return group, artifact
    return None, package


def _find_maven_dependency(text: str, package: str) -> list[str]:
    group, artifact = _split_maven_name(package)
    matches: list[str] = []
    for _start, _end, block in _maven_blocks(text):
        block_artifact = _xml_child(block, "artifactId")
        block_group = _xml_child(block, "groupId")
        if not block_artifact or block_artifact != artifact:
            continue
        if group and block_group and block_group != group:
            continue
        matches.append(block)
    return matches


def _bump_maven_literal(text: str, package: str, fixed: str) -> tuple[str, str, str] | str | None:
    matches = _find_maven_dependency(text, package)
    if len(matches) != 1:
        return None
    block = matches[0]
    version = _xml_child(block, "version")
    if version is None:
        return None
    prop = _PROPERTY_REF.fullmatch(version)
    if prop:
        return f"property:{prop.group(1)}"
    if "${" in version:
        return None
    new_block = re.sub(
        rf"(<version>\s*){re.escape(version)}(\s*</version>)",
        rf"\g<1>{fixed}\g<2>",
        block,
        count=1,
        flags=re.IGNORECASE,
    )
    if new_block == block or text.count(block) != 1:
        return None
    return block, new_block, text.replace(block, new_block, 1)


def _property_usage_artifacts(text: str, prop: str) -> set[str]:
    artifacts: set[str] = set()
    token = "${" + prop + "}"
    for _start, _end, block in _maven_blocks(text):
        version = _xml_child(block, "version")
        if version == token:
            artifact = _xml_child(block, "artifactId") or ""
            group = _xml_child(block, "groupId") or ""
            artifacts.add(f"{group}:{artifact}" if group else artifact)
    return artifacts


def _bump_maven_property(text: str, prop: str, fixed: str) -> tuple[str, str, str] | None:
    pattern = re.compile(rf"(<{re.escape(prop)}>\s*)([^<]+?)(\s*</{re.escape(prop)}>)")
    matches = list(pattern.finditer(text))
    if len(matches) != 1:
        return None
    match = matches[0]
    old = match.group(0)
    new = f"{match.group(1)}{fixed}{match.group(3)}"
    if text.count(old) != 1:
        return None
    return old, new, text.replace(old, new, 1)


def _maven_management_snippet(package: str, fixed: str) -> str:
    group, artifact = _split_maven_name(package)
    group_line = f"      <groupId>{group}</groupId>\n" if group else ""
    return (
        "<dependencyManagement>\n"
        "  <dependencies>\n"
        "    <dependency>\n"
        f"{group_line}"
        f"      <artifactId>{artifact}</artifactId>\n"
        f"      <version>{fixed}</version>\n"
        "    </dependency>\n"
        "  </dependencies>\n"
        "</dependencyManagement>"
    )


def _bump_gomod(text: str, package: str, fixed: str) -> tuple[str, str, str] | None:
    target_ver = with_go_v_prefix(fixed)
    matches: list[str] = []
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("//") or stripped.startswith("module "):
            continue
        if stripped.startswith("require "):
            parts = stripped.split()
            if len(parts) >= 3 and parts[1] == package:
                matches.append(line)
            continue
        match = _GO_REQUIRE.match(line)
        if match and match.group("mod") == package:
            matches.append(line)
    if len(matches) != 1:
        return None
    old = matches[0]
    match = _GO_REQUIRE.match(old)
    if match:
        new = f"{match.group('lead')}{match.group('mod')} {target_ver}{match.group('rest')}"
    else:
        parts = old.split()
        # Preserve leading whitespace.
        lead = old[: len(old) - len(old.lstrip())]
        if parts[0] == "require":
            new = f"{lead}require {parts[1]} {target_ver}"
            if len(parts) > 3:
                new += " " + " ".join(parts[3:])
        else:
            return None
    updated = _replace_unique_line(text, old, new)
    if updated is None:
        return None
    return old, new, updated


def _last_user(text: str) -> str | None:
    last = None
    for line in text.splitlines():
        match = _USER_LINE.match(line)
        if match:
            last = match.group(1)
    return last


def _harden_dockerfile_user(text: str) -> tuple[str, str, str] | None:
    last = _last_user(text)
    newline = _newline_of(text)
    if last is None:
        before = text.splitlines()[-1] if text.splitlines() else ""
        addition = "USER nobody"
        suffix = "" if text.endswith(("\n", "\r\n")) or text == "" else newline
        updated = text + suffix + addition + newline
        return before, addition, updated
    if last.lower() in {"root", "0"}:
        old: str | None = None
        for line in text.splitlines():
            match = _USER_LINE.match(line)
            if match and match.group(1) == last:
                old = line
        if old is None:
            return None
        new = re.sub(r"(USER\s+)\S+", r"\1nobody", old, count=1, flags=re.IGNORECASE)
        rewritten = _replace_unique_line(text, old, new)
        if rewritten is None:
            return None
        return old, new, rewritten
    return None


def _from_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if _FROM_LINE.match(line)]


def _unpinned_from(image: str) -> bool:
    if image.lower() == "scratch" or image.startswith("$"):
        return False
    if "@sha256:" in image:
        return False
    if ":" not in image.split("/")[-1]:
        return True
    tag = image.rsplit(":", 1)[-1]
    return tag.lower() == "latest"


def _download_hardening_snippet(finding: Finding) -> tuple[str, str]:
    snippet = str(finding.extra.get("snippet") or finding.download_url or "")
    url = finding.download_url or "https://example.invalid/artifact"
    after = (
        f"RUN curl -fsSL -o /tmp/download.artifact {url} \\\n"
        '    && echo "<published-sha256>  /tmp/download.artifact" | sha256sum -c -'
    )
    return snippet, after


def _diff_lines(text: str) -> tuple[list[str], bool]:
    missing_newline = bool(text) and not text.endswith(("\n", "\r\n"))
    lines = text.splitlines(keepends=True)
    if missing_newline and lines:
        lines[-1] = lines[-1] + "\n"
    elif missing_newline:
        lines = ["\n"]
    return lines, missing_newline


def make_unified_diff(path: str, before: str, after: str) -> str:
    before_lines, before_missing = _diff_lines(before)
    after_lines, after_missing = _diff_lines(after)
    diff = list(
        difflib.unified_diff(
            before_lines,
            after_lines,
            fromfile=f"a/{path}",
            tofile=f"b/{path}",
            lineterm="\n",
        )
    )
    rendered: list[str] = []
    for line in diff:
        rendered.append(line if line.endswith("\n") else line + "\n")
    text = "".join(rendered)
    if (before_missing or after_missing) and not text.endswith("\\ No newline at end of file\n"):
        text += "\\ No newline at end of file\n"
    return text


def _manual(
    findings: list[Finding],
    *,
    path: str,
    reason: str,
    kind: ProposalKind = "manual",
    fixed: str | None = None,
    before: str | None = None,
    after: str | None = None,
    status: ProposalStatus = "manual",
) -> Proposal:
    lead = findings[0]
    package = lead.package_name
    suffix = lead.cve_id or lead.finding_id
    return Proposal(
        proposal_id=_proposal_id(path, package, suffix),
        status=status,
        kind=kind,
        target_path=path,
        finding_ids=[item.finding_id for item in findings],
        cve_ids=_cve_ids(findings),
        titles=[item.title for item in findings],
        package_name=package,
        installed_version=lead.installed_version,
        fixed_version=fixed or lead.fixed_version,
        severity=_highest_severity(findings),
        kev=any(bool(item.kev) for item in findings),
        difficulty=_highest_difficulty(findings),
        rationale=reason,
        before=before,
        after=after,
        manual_reason=reason,
    )


def _actionable(
    findings: list[Finding],
    *,
    path: str,
    kind: ProposalKind,
    status: ProposalStatus,
    fixed: str,
    before: str | None,
    after: str | None,
    rationale: str,
    follow_up: str | None = None,
    language: str = "diff",
    patchable: bool = False,
    original: str | None = None,
    updated: str | None = None,
) -> Proposal:
    lead = findings[0]
    return Proposal(
        proposal_id=_proposal_id(path, lead.package_name, fixed),
        status=status,
        kind=kind,
        target_path=path,
        finding_ids=[item.finding_id for item in findings],
        cve_ids=_cve_ids(findings),
        titles=[item.title for item in findings],
        package_name=lead.package_name,
        installed_version=lead.installed_version,
        fixed_version=fixed,
        severity=_highest_severity(findings),
        kev=any(bool(item.kev) for item in findings),
        difficulty=_highest_difficulty(findings),
        rationale=rationale,
        before=before,
        after=after,
        snippet_language=language,
        follow_up=follow_up,
        patch_before=original if patchable else None,
        patch_after=updated if patchable else None,
    )


def _kind_label(kind: ProposalKind) -> str:
    return {
        "direct-bump": "direct bump",
        "transitive-override": "transitive override",
        "dockerfile-hardening": "Dockerfile hardening",
        "manual": "manual review",
    }[kind]


def _rationale(findings: list[Finding], kind: ProposalKind, fixed: str | None) -> str:
    cves = ", ".join(_cve_ids(findings)) or findings[0].title
    kev = "KEV" if any(item.kev for item in findings) else "not KEV"
    package = findings[0].package_name or findings[0].source_path
    installed = findings[0].installed_version or "unknown"
    target = fixed or "n/a"
    return (
        f"{_kind_label(kind)} for {package} ({installed} -> {target}); "
        f"resolves {cves}; severity {_highest_severity(findings)}; {kev}; "
        f"difficulty {_highest_difficulty(findings)}."
    )


def _group_key(finding: Finding, target: str) -> tuple[str, str, str]:
    package = finding.package_name or finding.finding_id
    return (target, finding.kind, package)


def build_proposals(src: Path | None, findings: list[Finding]) -> ProposalBundle:
    bundle = ProposalBundle()
    if src is None:
        for finding in sorted(findings, key=finding_sort_key):
            bundle.proposals.append(
                _manual(
                    [finding],
                    path=finding.source_path,
                    reason=(
                        "SBOM re-scan has no mounted source tree, so Heimdall cannot "
                        "inspect manifests or emit a patch. Re-run a folder scan to "
                        "generate file-level fixes."
                    ),
                )
            )
        return bundle

    grouped: dict[tuple[str, str, str], list[Finding]] = defaultdict(list)
    unresolved: list[tuple[Finding, str]] = []

    for finding in findings:
        target, reason = resolve_editable_path(src, finding.source_path)
        if target is None:
            unresolved.append((finding, reason or "unresolved"))
            continue
        grouped[_group_key(finding, target)].append(finding)

    file_text: dict[str, str] = {}

    def load(path: str) -> str | None:
        if path not in file_text:
            text = _read_text(src / path)
            if text is None:
                return None
            file_text[path] = text
            bundle.file_originals[path] = text
        return file_text[path]

    pending_updates: dict[str, str] = {}

    def current(path: str) -> str | None:
        if path in pending_updates:
            return pending_updates[path]
        return load(path)

    for finding, reason in unresolved:
        if reason == "nested-archive":
            note = (
                "Finding is inside a nested archive and no editable manifest exists in /src. "
                "Rebuild or replace the vendored archive after upgrading the affected component."
            )
        elif reason == "no-editable-manifest":
            note = (
                "Only a lockfile or archive member was found; there is no editable manifest "
                "next to it. Update the parent manifest or replace the vendored artifact."
            )
        elif reason == "not-a-source-file":
            note = (
                "Finding comes from an image or fetched download scan, not an editable file "
                "in /src. Update the Dockerfile base image or the downloaded artifact, "
                "then re-scan."
            )
        else:
            note = f"Heimdall could not open an editable source file for `{finding.source_path}`."
        if finding.unfixed or (finding.kind == "vulnerability" and not finding.fixed_version):
            note = (
                "No upstream fixed version is published. " + note
                if finding.kind == "vulnerability"
                else note
            )
        bundle.proposals.append(_manual([finding], path=finding.source_path, reason=note))

    for (target, kind, package), items in sorted(grouped.items()):
        items = sorted(items, key=finding_sort_key)
        text = current(target)
        if text is None:
            for finding in items:
                bundle.proposals.append(
                    _manual(
                        [finding],
                        path=target,
                        reason=f"Could not read `{target}` from the read-only source tree.",
                    )
                )
            continue

        if kind == "vulnerability":
            _handle_vulnerability_group(
                bundle,
                pending_updates,
                items,
                target=target,
                package=package,
                text=text,
            )
            continue
        if kind == "misconfiguration":
            _handle_misconfig_group(bundle, pending_updates, items, target=target, text=text)
            continue
        if kind == "download":
            _handle_download_group(bundle, items, target=target, text=text)
            continue
        for finding in items:
            bundle.proposals.append(
                _manual(
                    [finding],
                    path=target,
                    reason=finding.fix_hint or finding.description,
                )
            )

    bundle.file_updates = pending_updates
    bundle.proposals.sort(key=lambda item: (item.target_path, item.proposal_id))
    return bundle


def _handle_vulnerability_group(
    bundle: ProposalBundle,
    pending_updates: dict[str, str],
    items: list[Finding],
    *,
    target: str,
    package: str,
    text: str,
) -> None:
    if any(item.unfixed or not item.fixed_version for item in items):
        unfixed = [item for item in items if item.unfixed or not item.fixed_version]
        bundle.proposals.append(
            _manual(
                unfixed,
                path=target,
                reason=(
                    "No upstream fixed version is published for this CVE. Isolate or disable "
                    "the affected component and watch the advisory for a patch."
                ),
            )
        )
        items = [item for item in items if item.fixed_version and not item.unfixed]
        if not items:
            return

    installed = items[0].installed_version
    fixed = highest_required_version(installed, [item.fixed_version for item in items])
    if not fixed:
        bundle.proposals.append(
            _manual(
                items,
                path=target,
                reason="Heimdall could not determine a safe fixed version from the advisory data.",
            )
        )
        return
    if is_major_bump(installed, fixed):
        bundle.proposals.append(
            _manual(
                items,
                path=target,
                reason=(
                    f"Upgrade of {package} from {installed or 'unknown'} to {fixed} is a major "
                    "version bump and may include breaking changes. Review the changelog, then "
                    "apply the version change manually."
                ),
                fixed=fixed,
            )
        )
        return

    name = Path(target).name.lower()
    relation = items[0].dependency_relation
    working = pending_updates.get(target, text)

    if name.startswith("requirements") and name.endswith(".txt"):
        if any(_HASH_MARK.search(line) for line in working.splitlines()):
            hashed = _python_requirement_matches(working, package)
            if hashed and any("--hash=" in line or line.rstrip().endswith("\\") for line in hashed):
                bundle.proposals.append(
                    _manual(
                        items,
                        path=target,
                        reason=(
                            "The requirements line uses hashes or continuations. Bumping the "
                            "version without refreshed hashes would make the file uninstallable."
                        ),
                        fixed=fixed,
                    )
                )
                return
        result = _bump_requirements_file(working, package, fixed)
        _commit_edit(
            bundle,
            pending_updates,
            items,
            target=target,
            kind="direct-bump",
            fixed=fixed,
            result=result,
            follow_up=None,
        )
        return

    if name == "pyproject.toml":
        result = _bump_pyproject(working, package, fixed)
        _commit_edit(
            bundle,
            pending_updates,
            items,
            target=target,
            kind="direct-bump" if relation != "transitive" else "transitive-override",
            fixed=fixed,
            result=result,
        )
        return

    if name == "package.json":
        _handle_package_json(
            bundle,
            pending_updates,
            items,
            target=target,
            package=package,
            text=working,
            fixed=fixed,
            relation=relation,
        )
        return

    if name == "pom.xml":
        _handle_pom(
            bundle,
            pending_updates,
            items,
            target=target,
            package=package,
            text=working,
            fixed=fixed,
            relation=relation,
        )
        return

    if name == "go.mod":
        result = _bump_gomod(working, package, fixed)
        _commit_edit(
            bundle,
            pending_updates,
            items,
            target=target,
            kind="direct-bump" if relation != "transitive" else "transitive-override",
            fixed=with_go_v_prefix(fixed),
            result=result,
            follow_up="go mod tidy",
        )
        return

    bundle.proposals.append(
        _manual(
            items,
            path=target,
            reason=(
                f"`{target}` is not a supported editable manifest for automatic patches. "
                f"Upgrade {package} to {fixed} manually."
            ),
            fixed=fixed,
        )
    )


def _commit_edit(
    bundle: ProposalBundle,
    pending_updates: dict[str, str],
    items: list[Finding],
    *,
    target: str,
    kind: ProposalKind,
    fixed: str,
    result: tuple[str, str, str] | None,
    follow_up: str | None = None,
) -> None:
    if result is None:
        bundle.proposals.append(
            _manual(
                items,
                path=target,
                reason=(
                    f"No unique, unambiguous match for {items[0].package_name or target} "
                    f"was found in `{target}`. Apply the upgrade to {fixed} manually."
                ),
                fixed=fixed,
            )
        )
        return
    before, after, updated = result
    original = bundle.file_originals[target]
    pending_updates[target] = updated
    bundle.proposals.append(
        _actionable(
            items,
            path=target,
            kind=kind,
            status="patched",
            fixed=fixed,
            before=before,
            after=after,
            rationale=_rationale(items, kind, fixed),
            follow_up=follow_up,
            patchable=True,
            original=original,
            updated=updated,
        )
    )


def _handle_package_json(
    bundle: ProposalBundle,
    pending_updates: dict[str, str],
    items: list[Finding],
    *,
    target: str,
    package: str,
    text: str,
    fixed: str,
    relation: str,
) -> None:
    try:
        data = json.loads(text)
    except json.JSONDecodeError:
        bundle.proposals.append(
            _manual(
                items,
                path=target,
                reason="package.json is not valid JSON, so Heimdall will not emit a patch hunk.",
                fixed=fixed,
            )
        )
        return
    if not isinstance(data, dict):
        bundle.proposals.append(
            _manual(items, path=target, reason="package.json root is not an object.", fixed=fixed)
        )
        return
    directs = _package_json_sections(data)
    version = strip_v_prefix(fixed)
    if package in directs:
        rewritten = _npm_rewrite_spec(directs[package], version)
        if rewritten is None:
            bundle.proposals.append(
                _manual(
                    items,
                    path=target,
                    reason=(
                        f"The current specifier `{directs[package]}` is a complex range. "
                        "Update it manually after reviewing compatibility."
                    ),
                    fixed=fixed,
                    before=f'"{package}": "{directs[package]}"',
                    after=f'"{package}": "{version}"',
                    status="snippet-only",
                )
            )
            return
        updated = _replace_json_dep_spec(text, package, directs[package], rewritten)
        if updated is None:
            bundle.proposals.append(
                _manual(
                    items,
                    path=target,
                    reason="Could not uniquely rewrite the package.json dependency specifier.",
                    fixed=fixed,
                )
            )
            return
        pending_updates[target] = updated
        bundle.proposals.append(
            _actionable(
                items,
                path=target,
                kind="direct-bump",
                status="patched",
                fixed=version,
                before=f'"{package}": "{directs[package]}"',
                after=f'"{package}": "{rewritten}"',
                rationale=_rationale(items, "direct-bump", version),
                patchable=True,
                original=bundle.file_originals[target],
                updated=updated,
            )
        )
        return

    updated = _insert_or_update_overrides(text, package, version)
    before = '"overrides": { ... }' if "overrides" in data else "(no overrides block)"
    after = f'"overrides": {{ "{package}": "{version}" }}'
    if updated is None:
        bundle.proposals.append(
            _actionable(
                items,
                path=target,
                kind="transitive-override",
                status="snippet-only",
                fixed=version,
                before=before,
                after=after,
                rationale=_rationale(items, "transitive-override", version),
                language="json",
            )
        )
        return
    pending_updates[target] = updated
    bundle.proposals.append(
        _actionable(
            items,
            path=target,
            kind="transitive-override",
            status="patched",
            fixed=version,
            before=before,
            after=after,
            rationale=_rationale(items, "transitive-override", version),
            language="json",
            patchable=True,
            original=bundle.file_originals[target],
            updated=updated,
        )
    )
    del relation


def _handle_pom(
    bundle: ProposalBundle,
    pending_updates: dict[str, str],
    items: list[Finding],
    *,
    target: str,
    package: str,
    text: str,
    fixed: str,
    relation: str,
) -> None:
    version = strip_v_prefix(fixed)
    if relation == "transitive":
        snippet = _maven_management_snippet(package, version)
        bundle.proposals.append(
            _actionable(
                items,
                path=target,
                kind="transitive-override",
                status="snippet-only",
                fixed=version,
                before="(transitive dependency; no direct <version> to bump)",
                after=snippet,
                rationale=_rationale(items, "transitive-override", version),
                language="xml",
            )
        )
        return

    result = _bump_maven_literal(text, package, version)
    if isinstance(result, str) and result.startswith("property:"):
        prop = result.split(":", 1)[1]
        users = _property_usage_artifacts(text, prop)
        bumped = _bump_maven_property(text, prop, version)
        if len(users) == 1 and bumped is not None:
            _commit_edit(
                bundle,
                pending_updates,
                items,
                target=target,
                kind="direct-bump",
                fixed=version,
                result=bumped,
            )
            return
        before = f"<{prop}>...</{prop}>"
        after = f"<{prop}>{version}</{prop}>"
        reason = f"Version is controlled by `${{{prop}}}`. " + (
            "The property is shared by multiple dependencies, so Heimdall will not "
            "rewrite it automatically."
            if len(users) != 1
            else "The property definition is missing or not unique."
        )
        bundle.proposals.append(
            _manual(
                items,
                path=target,
                reason=reason,
                fixed=version,
                before=before,
                after=after,
                status="snippet-only",
            )
        )
        return
    if result is None:
        # Direct dependency with no literal version: still offer dependencyManagement.
        matches = _find_maven_dependency(text, package)
        if len(matches) == 1 and _xml_child(matches[0], "version") is None:
            snippet = _maven_management_snippet(package, version)
            bundle.proposals.append(
                _actionable(
                    items,
                    path=target,
                    kind="direct-bump",
                    status="snippet-only",
                    fixed=version,
                    before=matches[0].strip(),
                    after=snippet,
                    rationale=_rationale(items, "direct-bump", version),
                    language="xml",
                )
            )
            return
        bundle.proposals.append(
            _manual(
                items,
                path=target,
                reason=(
                    f"Could not uniquely match a literal <version> for {package} in `{target}`."
                ),
                fixed=version,
            )
        )
        return
    if not isinstance(result, tuple):
        bundle.proposals.append(
            _manual(
                items,
                path=target,
                reason=f"Could not rewrite `{target}` for {package}.",
                fixed=version,
            )
        )
        return
    _commit_edit(
        bundle,
        pending_updates,
        items,
        target=target,
        kind="direct-bump",
        fixed=version,
        result=result,
    )


def _handle_misconfig_group(
    bundle: ProposalBundle,
    pending_updates: dict[str, str],
    items: list[Finding],
    *,
    target: str,
    text: str,
) -> None:
    working = pending_updates.get(target, text)
    if not is_dockerfile(Path(target)):
        for finding in items:
            bundle.proposals.append(
                _manual(
                    [finding],
                    path=target,
                    reason=finding.fix_hint or finding.description,
                )
            )
        return
    for finding in items:
        ident = str(finding.extra.get("misconfig_id") or "")
        title = finding.title.lower()
        if ident == "DS002" or "user should not be" in title or "root" in title:
            hardened = _harden_dockerfile_user(working)
            if hardened is None:
                last = _last_user(working)
                bundle.proposals.append(
                    _actionable(
                        [finding],
                        path=target,
                        kind="dockerfile-hardening",
                        status="snippet-only",
                        fixed="non-root",
                        before=f"USER {last}" if last else "(no USER instruction)",
                        after=None,
                        rationale=(
                            "Dockerfile hardening: the final stage already sets "
                            f"`USER {last}`. Confirm that account is non-root at runtime."
                        ),
                    )
                )
                continue
            before, after, updated = hardened
            pending_updates[target] = updated
            working = updated
            bundle.proposals.append(
                _actionable(
                    [finding],
                    path=target,
                    kind="dockerfile-hardening",
                    status="patched",
                    fixed="non-root",
                    before=before,
                    after=after,
                    rationale=(
                        "Dockerfile hardening: run the final image as a non-root user. "
                        f"{finding.title}."
                    ),
                    patchable=True,
                    original=bundle.file_originals[target],
                    updated=updated,
                )
            )
            continue
        from_lines = _from_lines(working)
        unpinned: list[str] = []
        for line in from_lines:
            from_match = _FROM_LINE.match(line)
            if from_match and _unpinned_from(from_match.group("image")):
                unpinned.append(line)
        about_base = ident in {"DS001", "DS004"} or "latest" in title or "unpinned" in title
        if about_base:
            bundle.proposals.append(
                _manual(
                    [finding],
                    path=target,
                    reason=(
                        "Base image is unpinned or uses ':latest', but Heimdall will not invent "
                        "a replacement tag. Pin FROM to a specific version or digest."
                    ),
                    before=unpinned[0] if unpinned else (from_lines[0] if from_lines else None),
                )
            )
            continue
        bundle.proposals.append(
            _manual(
                [finding],
                path=target,
                reason=finding.fix_hint or finding.description,
            )
        )


def _handle_download_group(
    bundle: ProposalBundle,
    items: list[Finding],
    *,
    target: str,
    text: str,
) -> None:
    _ = text
    for finding in items:
        if finding.checksum_present and finding.version_pinned and not finding.follows_redirects:
            bundle.proposals.append(
                _manual(
                    [finding],
                    path=target,
                    reason="Download is already pinned and checksum-verified.",
                )
            )
            continue
        before, after = _download_hardening_snippet(finding)
        bundle.proposals.append(
            _actionable(
                [finding],
                path=target,
                kind="dockerfile-hardening" if is_dockerfile(Path(target)) else "manual",
                status="snippet-only",
                fixed="checksum-pin",
                before=before,
                after=after,
                rationale=(
                    "Dockerfile hardening: pin the download and verify a published SHA-256 "
                    "checksum. Heimdall does not invent checksums, so this stays snippet-only."
                ),
                language="dockerfile",
            )
        )


def annotate_findings(findings: list[Finding], bundle: ProposalBundle) -> None:
    by_id: dict[str, Proposal] = {}
    for proposal in bundle.proposals:
        for finding_id in proposal.finding_ids:
            by_id[finding_id] = proposal
    for finding in findings:
        matched = by_id.get(finding.finding_id)
        if matched is None:
            finding.proposal_status = "manual"
            finding.proposal_id = None
            continue
        finding.proposal_status = matched.status
        finding.proposal_id = matched.proposal_id


def render_proposed_fixes_md(bundle: ProposalBundle, generated_at: str) -> str:
    lines: list[str] = [
        "# Heimdall proposed code fixes",
        "",
        f"Generated: `{generated_at}`",
        "",
        "Heimdall never writes to the scanned source tree. Review each proposal, then apply "
        "the companion patch from the project root:",
        "",
        "```bash",
        "git apply --check proposed-fixes.patch",
        "git apply proposed-fixes.patch",
        "```",
        "",
        "The patch contains only deterministic, conflict-free hunks. Ambiguous, major-version, "
        "nested-archive, and unfixed items are listed under manual review.",
        "",
    ]
    counts = bundle.counts()
    lines.append(
        f"Proposals: {counts['total']} "
        f"(patched {counts['patched']}, snippet-only {counts['snippet_only']}, "
        f"manual {counts['manual']})"
    )
    lines.append("")

    actionable = [item for item in bundle.proposals if item.status != "manual"]
    manual = [item for item in bundle.proposals if item.status == "manual"]
    grouped: dict[str, list[Proposal]] = defaultdict(list)
    for item in actionable:
        grouped[item.target_path].append(item)

    if not grouped:
        lines.append("No automatic or snippet-level file edits were generated.")
        lines.append("")
    for path in sorted(grouped):
        lines.append(f"## `{path}`")
        lines.append("")
        for item in grouped[path]:
            heading = item.package_name or (item.cve_ids[0] if item.cve_ids else item.titles[0])
            lines.append(f"### {heading}")
            lines.append("")
            lines.append(f"- Status: `{item.status}`")
            lines.append(f"- Kind: {_kind_label(item.kind)}")
            lines.append(f"- Rationale: {item.rationale}")
            if item.cve_ids:
                lines.append(f"- CVEs: {', '.join(f'`{cve}`' for cve in item.cve_ids)}")
            lines.append(f"- Severity: {item.severity}")
            lines.append(f"- KEV: {'yes' if item.kev else 'no'}")
            lines.append(f"- Difficulty: {item.difficulty}")
            if item.follow_up:
                lines.append(f"- Follow-up: `{item.follow_up}`")
            lines.append("")
            if item.before is not None and item.after is not None and item.before != item.after:
                lines.append("```diff")
                for before_line in item.before.splitlines() or [""]:
                    lines.append(f"-{before_line}")
                for after_line in item.after.splitlines() or [""]:
                    lines.append(f"+{after_line}")
                lines.append("```")
                lines.append("")

    lines.append("## Manual review")
    lines.append("")
    if not manual:
        lines.append("No manual-review items.")
        lines.append("")
    else:
        for item in manual:
            if item.cve_ids:
                ident = ", ".join(item.cve_ids)
            elif item.titles:
                ident = item.titles[0]
            else:
                ident = item.proposal_id
            pkg = item.package_name or item.target_path
            lines.append(f"### `{item.target_path}` — {pkg}")
            lines.append("")
            lines.append(f"- Finding: {ident}")
            lines.append(f"- Severity: {item.severity}")
            lines.append(f"- KEV: {'yes' if item.kev else 'no'}")
            lines.append(f"- Difficulty: {item.difficulty}")
            lines.append(f"- Why no patch: {item.manual_reason or item.rationale}")
            if item.fixed_version:
                lines.append(
                    f"- Suggested next step: upgrade `{pkg}` to `{item.fixed_version}` "
                    "after review."
                )
            else:
                lines.append(
                    "- Suggested next step: isolate the component, track the advisory, and re-scan."
                )
            if item.before and item.after:
                lines.append("")
                lines.append("```diff")
                for before_line in item.before.splitlines() or [""]:
                    lines.append(f"-{before_line}")
                for after_line in item.after.splitlines() or [""]:
                    lines.append(f"+{after_line}")
                lines.append("```")
            lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def render_patch(bundle: ProposalBundle) -> str:
    chunks: list[str] = []
    for path in sorted(bundle.file_updates):
        original = bundle.file_originals.get(path)
        updated = bundle.file_updates[path]
        if original is None or original == updated:
            continue
        chunks.append(make_unified_diff(path, original, updated))
    return "".join(chunks)


def write_proposed_fixes(out_dir: Path, bundle: ProposalBundle, generated_at: str) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "proposed-fixes.md").write_text(
        render_proposed_fixes_md(bundle, generated_at),
        encoding="utf-8",
    )
    (out_dir / "proposed-fixes.patch").write_text(render_patch(bundle), encoding="utf-8")
