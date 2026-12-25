"""Trivy JSON parser tests."""

from __future__ import annotations

from heimdall.trivy import parse_trivy_results

TRIVY_PAYLOAD = {
    "Results": [
        {
            "Target": "pom.xml",
            "Class": "lang-pkgs",
            "Type": "pom",
            "Vulnerabilities": [
                {
                    "VulnerabilityID": "CVE-2021-44228",
                    "PkgName": "org.apache.logging.log4j:log4j-core",
                    "InstalledVersion": "2.14.1",
                    "FixedVersion": "2.15.0, 2.12.2, 2.3.1",
                    "Severity": "CRITICAL",
                    "Title": "Remote code injection in Log4j",
                    "Description": "JNDI features do not protect against attacker controlled LDAP.",
                    "CweIDs": ["CWE-502", "CWE-917"],
                    "References": ["https://nvd.nist.gov/vuln/detail/CVE-2021-44228"],
                    "CVSS": {
                        "nvd": {
                            "V3Vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
                            "V3Score": 10.0,
                        }
                    },
                },
                {
                    "VulnerabilityID": "CVE-2099-0001",
                    "PkgName": "com.example:unfixed-lib",
                    "InstalledVersion": "1.0.0",
                    "Severity": "HIGH",
                    "Title": "Unfixed issue",
                    "Description": "No patch yet.",
                    "CweIDs": ["CWE-400"],
                },
            ],
        },
        {
            "Target": "Dockerfile",
            "Class": "config",
            "Type": "dockerfile",
            "Misconfigurations": [
                {
                    "ID": "DS002",
                    "Title": "Image user should not be root",
                    "Description": "Running as root is discouraged.",
                    "Severity": "HIGH",
                    "Status": "FAIL",
                    "References": ["https://avd.aquasec.com/misconfig/ds002"],
                },
                {
                    "ID": "DS001",
                    "Title": "passing check",
                    "Severity": "LOW",
                    "Status": "PASS",
                },
            ],
        },
    ]
}


def test_parse_vulnerabilities_and_misconfig() -> None:
    findings = parse_trivy_results(TRIVY_PAYLOAD)
    kinds = {f.kind for f in findings}
    assert kinds == {"vulnerability", "misconfiguration"}
    log4j = next(f for f in findings if f.cve_id == "CVE-2021-44228")
    assert log4j.package_name == "org.apache.logging.log4j:log4j-core"
    assert log4j.cvss_score == 10.0
    assert log4j.cvss_vector is not None
    assert "CWE-502" in log4j.cwe_ids
    assert log4j.unfixed is False
    unfixed = next(f for f in findings if f.cve_id == "CVE-2099-0001")
    assert unfixed.unfixed is True
    mis = next(f for f in findings if f.kind == "misconfiguration")
    assert mis.title == "Image user should not be root"
    assert all(f.title != "passing check" for f in findings)


def test_path_rewriter_nested_archive() -> None:
    findings = parse_trivy_results(
        TRIVY_PAYLOAD,
        path_rewriter=lambda target: f"vendor/app.zip!/{target}",
    )
    assert findings[0].source_path.startswith("vendor/app.zip!/")
