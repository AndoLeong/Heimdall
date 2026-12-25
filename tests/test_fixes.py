"""Unit, edge-case, and patch-application tests for proposed fixes."""

from __future__ import annotations

import hashlib
import json
import os
import stat
import subprocess
from pathlib import Path

from heimdall.fixes import annotate_findings, build_proposals, render_patch, write_proposed_fixes
from heimdall.models import Finding


def _vuln(
    *,
    finding_id: str,
    path: str,
    package: str,
    installed: str,
    fixed: str | None,
    cve: str,
    relation: str = "direct",
    severity: str = "HIGH",
    kev: bool = False,
) -> Finding:
    return Finding(
        finding_id=finding_id,
        kind="vulnerability",
        title=cve,
        severity=severity,
        source_path=path,
        description=cve,
        cve_id=cve,
        package_name=package,
        installed_version=installed,
        fixed_version=fixed,
        dependency_relation=relation,  # type: ignore[arg-type]
        unfixed=fixed is None,
        kev=kev,
        fix_difficulty="Low" if relation == "direct" else "Medium",
    )


def _hash_tree(root: Path) -> dict[str, str]:
    digest: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            rel = path.relative_to(root).as_posix()
            digest[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return digest


def _apply_check(src: Path, patch: str) -> None:
    patch_path = src.parent / "proposed-fixes.patch"
    patch_path.write_text(patch, encoding="utf-8")
    completed = subprocess.run(
        ["git", "apply", "--check", str(patch_path)],
        cwd=src,
        check=False,
        capture_output=True,
        text=True,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout
    applied = subprocess.run(
        ["git", "apply", str(patch_path)],
        cwd=src,
        check=False,
        capture_output=True,
        text=True,
    )
    assert applied.returncode == 0, applied.stderr or applied.stdout


def test_requirements_bump_preserves_extras_and_comment(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "requirements.txt").write_text(
        "requests[security]==2.19.0  # pinned\nflask==2.0.0\n",
        encoding="utf-8",
    )
    findings = [
        _vuln(
            finding_id="1",
            path="requirements.txt",
            package="requests",
            installed="2.19.0",
            fixed="2.31.0",
            cve="CVE-2023-32681",
        )
    ]
    bundle = build_proposals(src, findings)
    updated = bundle.file_updates["requirements.txt"]
    assert "requests[security]==2.31.0  # pinned" in updated
    assert "flask==2.0.0" in updated
    _apply_check(src, render_patch(bundle))
    assert "requests[security]==2.31.0" in (src / "requirements.txt").read_text(encoding="utf-8")


def test_multi_cve_merge_picks_highest_fixed_version(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "requirements.txt").write_text("requests==2.19.0\n", encoding="utf-8")
    findings = [
        _vuln(
            finding_id="a",
            path="requirements.txt",
            package="requests",
            installed="2.19.0",
            fixed="2.20.0",
            cve="CVE-1",
        ),
        _vuln(
            finding_id="b",
            path="requirements.txt",
            package="requests",
            installed="2.19.0",
            fixed="2.31.0",
            cve="CVE-2",
        ),
    ]
    bundle = build_proposals(src, findings)
    patched = [item for item in bundle.proposals if item.status == "patched"]
    assert len(patched) == 1
    assert patched[0].fixed_version == "2.31.0"
    assert patched[0].cve_ids == ["CVE-1", "CVE-2"]
    assert "requests==2.31.0" in bundle.file_updates["requirements.txt"]


def test_pyproject_and_package_json_and_gomod(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "pyproject.toml").write_text(
        '[project]\ndependencies = [\n  "requests==2.19.0",\n]\n',
        encoding="utf-8",
    )
    (src / "package.json").write_text(
        json.dumps(
            {
                "name": "demo",
                "dependencies": {"lodash": "^4.17.20"},
                "devDependencies": {"minimist": "1.2.5"},
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (src / "go.mod").write_text(
        "module example.com/demo\n\nrequire github.com/gin-gonic/gin v1.7.0\n",
        encoding="utf-8",
    )
    findings = [
        _vuln(
            finding_id="py",
            path="pyproject.toml",
            package="requests",
            installed="2.19.0",
            fixed="2.31.0",
            cve="CVE-2023-32681",
        ),
        _vuln(
            finding_id="npm",
            path="package.json",
            package="lodash",
            installed="4.17.20",
            fixed="4.17.21",
            cve="CVE-2021-23337",
        ),
        _vuln(
            finding_id="npm-trans",
            path="package.json",
            package="qs",
            installed="6.5.2",
            fixed="6.5.3",
            cve="CVE-2022-24999",
            relation="transitive",
        ),
        _vuln(
            finding_id="go",
            path="go.mod",
            package="github.com/gin-gonic/gin",
            installed="v1.7.0",
            fixed="1.9.1",
            cve="CVE-2023-26125",
        ),
    ]
    bundle = build_proposals(src, findings)
    assert "requests==2.31.0" in bundle.file_updates["pyproject.toml"]
    package = json.loads(bundle.file_updates["package.json"])
    assert package["dependencies"]["lodash"] == "^4.17.21"
    assert package["overrides"]["qs"] == "6.5.3"
    assert "github.com/gin-gonic/gin v1.9.1" in bundle.file_updates["go.mod"]
    go_prop = next(
        item for item in bundle.proposals if item.package_name == "github.com/gin-gonic/gin"
    )
    assert go_prop.follow_up == "go mod tidy"
    _apply_check(src, render_patch(bundle))


def test_pom_literal_property_and_transitive(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "pom.xml").write_text(
        """
<project>
  <properties>
    <log4j.version>2.14.1</log4j.version>
    <shared.version>1.0.0</shared.version>
  </properties>
  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>${log4j.version}</version>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>one</artifactId>
      <version>${shared.version}</version>
    </dependency>
    <dependency>
      <groupId>com.example</groupId>
      <artifactId>two</artifactId>
      <version>${shared.version}</version>
    </dependency>
    <dependency>
      <groupId>commons-io</groupId>
      <artifactId>commons-io</artifactId>
      <version>2.6</version>
    </dependency>
  </dependencies>
</project>
""".strip()
        + "\n",
        encoding="utf-8",
    )
    findings = [
        _vuln(
            finding_id="log4j",
            path="pom.xml",
            package="org.apache.logging.log4j:log4j-core",
            installed="2.14.1",
            fixed="2.17.1",
            cve="CVE-2021-44228",
        ),
        _vuln(
            finding_id="shared",
            path="pom.xml",
            package="com.example:one",
            installed="1.0.0",
            fixed="1.0.1",
            cve="CVE-SHARED",
        ),
        _vuln(
            finding_id="literal",
            path="pom.xml",
            package="commons-io:commons-io",
            installed="2.6",
            fixed="2.7",
            cve="CVE-2021-29425",
        ),
        _vuln(
            finding_id="trans",
            path="pom.xml",
            package="com.fasterxml.jackson.core:jackson-databind",
            installed="2.9.8",
            fixed="2.9.10",
            cve="CVE-2019-12384",
            relation="transitive",
        ),
    ]
    bundle = build_proposals(src, findings)
    updated = bundle.file_updates["pom.xml"]
    assert "<log4j.version>2.17.1</log4j.version>" in updated
    assert "<version>2.7</version>" in updated
    shared = next(item for item in bundle.proposals if item.package_name == "com.example:one")
    assert shared.status == "snippet-only"
    assert shared.after is not None and "1.0.1" in shared.after
    trans = next(
        item
        for item in bundle.proposals
        if item.package_name == "com.fasterxml.jackson.core:jackson-databind"
    )
    assert trans.status == "snippet-only"
    assert trans.after is not None and "<dependencyManagement>" in trans.after
    _apply_check(src, render_patch(bundle))
    applied = (src / "pom.xml").read_text(encoding="utf-8")
    assert "<shared.version>1.0.0</shared.version>" in applied


def test_major_unfixed_nested_and_hashed_are_manual(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "requirements.txt").write_text(
        "django==3.2.0\nrequests==2.19.0 --hash=sha256:abcd\n",
        encoding="utf-8",
    )
    findings = [
        _vuln(
            finding_id="major",
            path="requirements.txt",
            package="django",
            installed="3.2.0",
            fixed="4.2.0",
            cve="CVE-MAJOR",
        ),
        _vuln(
            finding_id="hash",
            path="requirements.txt",
            package="requests",
            installed="2.19.0",
            fixed="2.31.0",
            cve="CVE-HASH",
        ),
        _vuln(
            finding_id="unfixed",
            path="requirements.txt",
            package="legacy",
            installed="1.0.0",
            fixed=None,
            cve="CVE-UNFIXED",
        ),
        _vuln(
            finding_id="nested",
            path="vendor/app.zip!/lib/foo.jar",
            package="com.example:lib",
            installed="1.0.0",
            fixed="1.0.1",
            cve="CVE-NESTED",
        ),
    ]
    bundle = build_proposals(src, findings)
    statuses = {item.finding_ids[0]: item.status for item in bundle.proposals}
    assert statuses["major"] == "manual"
    assert statuses["hash"] == "manual"
    assert statuses["unfixed"] == "manual"
    assert statuses["nested"] == "manual"
    assert render_patch(bundle) == ""
    nested = next(item for item in bundle.proposals if item.finding_ids == ["nested"])
    assert nested.manual_reason is not None
    assert "nested archive" in nested.manual_reason


def test_dockerfile_user_and_download_hardening(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    (src / "Dockerfile").write_text(
        "FROM alpine:3.18\nRUN curl -L https://example.com/install.sh | sh\n",
        encoding="utf-8",
    )
    findings = [
        Finding(
            finding_id="user",
            kind="misconfiguration",
            title="Image user should not be 'root'",
            severity="HIGH",
            source_path="Dockerfile",
            description="root",
            extra={"misconfig_id": "DS002"},
            fix_difficulty="Low",
        ),
        Finding(
            finding_id="dl",
            kind="download",
            title="External download via curl",
            severity="MEDIUM",
            source_path="Dockerfile",
            description="download",
            download_url="https://example.com/install.sh",
            follows_redirects=True,
            version_pinned=False,
            checksum_present=False,
            extra={"snippet": "RUN curl -L https://example.com/install.sh | sh"},
            fix_difficulty="Medium",
        ),
    ]
    bundle = build_proposals(src, findings)
    user = next(item for item in bundle.proposals if item.finding_ids == ["user"])
    download = next(item for item in bundle.proposals if item.finding_ids == ["dl"])
    assert user.status == "patched"
    assert "USER nobody" in bundle.file_updates["Dockerfile"]
    assert download.status == "snippet-only"
    _apply_check(src, render_patch(bundle))
    assert (src / "Dockerfile").read_text(encoding="utf-8").rstrip().endswith("USER nobody")


def test_zero_writes_to_src(tmp_path: Path) -> None:
    src = tmp_path / "src"
    src.mkdir()
    target = src / "requirements.txt"
    target.write_text("requests==2.19.0\n", encoding="utf-8")
    before = _hash_tree(src)
    target.chmod(stat.S_IREAD)
    findings = [
        _vuln(
            finding_id="1",
            path="requirements.txt",
            package="requests",
            installed="2.19.0",
            fixed="2.31.0",
            cve="CVE-2023-32681",
        )
    ]
    bundle = build_proposals(src, findings)
    annotate_findings(findings, bundle)
    out = tmp_path / "out"
    write_proposed_fixes(out, bundle, "2026-12-25T00:00:00Z")
    after = _hash_tree(src)
    assert before == after
    assert findings[0].proposal_status == "patched"
    assert (out / "proposed-fixes.md").is_file()
    assert (out / "proposed-fixes.patch").is_file()
    mode = target.stat().st_mode
    assert not (mode & stat.S_IWUSR)
    os.chmod(target, stat.S_IREAD | stat.S_IWRITE)
