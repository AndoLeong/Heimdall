# Heimdall developer fix report

Generated: `2026-12-25T00:00:00Z`
Posture: **Action required**
Findings: 5 (vulnerabilities 3, misconfigurations 1, downloads 1)
Enrichment: KEV `offline`, EPSS `offline`
Proposed fixes: [`proposed-fixes.md`](proposed-fixes.md) · patch [`proposed-fixes.patch`](proposed-fixes.patch)

Findings are grouped by manifest, archive, or Dockerfile. Direct and transitive dependencies are listed separately. Unfixed CVEs are collected at the end of each group.

## Enrichment notes

- KEV loaded from cache (offline mode)
- EPSS loaded from cache (offline mode)

## `Dockerfile`

### Misconfigurations

- **HIGH** Image user should not be 'root' — Apply the configuration change described in the finding, then re-scan.

### External downloads

- `https://example.com/install.sh` (does not follow redirects, version not pinned, no checksum verification). Pin the downloaded artifact to an immutable version or digest and verify a published checksum before use.

## `pom.xml`

### Direct dependencies

| Severity | CVE | Package | Installed -> Fixed | Scope | Difficulty | Hint |
| --- | --- | --- | --- | --- | --- | --- |
| CRITICAL | CVE-2021-44228 | org.apache.logging.log4j:log4j-core | 2.14.1 -> 2.17.1 | runtime | Low | Upgrade org.apache.logging.log4j:log4j-core from 2.14.1 to 2.17.1. |

## `requirements.txt`

### Direct dependencies

| Severity | CVE | Package | Installed -> Fixed | Scope | Difficulty | Hint |
| --- | --- | --- | --- | --- | --- | --- |
| MEDIUM | CVE-2023-32681 | requests | 2.19.0 -> 2.31.0 | runtime | Low | Upgrade requests from 2.19.0 to 2.31.0. |

## `vendor/app.zip`

### Unfixed CVEs

- **HIGH** `CVE-2099-0001` in `com.example:unfixed-lib` (1.0.0): No upstream fixed version is published yet. Isolate or disable the affected component and watch the advisory for a patch.
