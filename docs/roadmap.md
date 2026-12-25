# Heimdall roadmap

Workload key: **S** = small (about 1 PR), **M** = medium (about 2 PRs), **L** = large (about 3–4 PRs). Priority is value versus effort for a laptop + GitLab CI scanner.

## v1 — shipped in this foundation

Folder-first Docker scanner, nested archive inspection, static download reporting, opt-in fetch/image pulls, SBOM re-scan, KEV/EPSS enrichment, CVSS/CWE plain English, dual Markdown reports, host wrappers, GitLab CI example, and a local check script.

## v1.1 — proposed fixes

Deterministic `proposed-fixes.md` and `proposed-fixes.patch` generation for unique Python, Node, Maven, Go, and Dockerfile edits. `/src` stays read-only. Major upgrades, nested archives, shared Maven properties, and unfixed CVEs stay in manual review.

## v2 — higher signal, still deterministic

| Item | Value | Effort | Why |
| --- | --- | --- | --- |
| Static reachability with `govulncheck` for Go modules | High | M | Drops unused-module noise without executing the app. |
| Semgrep rules for first-party code next to dependency CVEs | High | M | Separates “library present” from “call site present”. |
| VEX (OpenVEX / CycloneDX VEX) output | High | S | Lets teams record not-affected justifications beside the SBOM. |
| SARIF export for GitLab / GitHub code scanning UIs | Medium | S | Reuses existing finding IDs; little new analysis. |
| `--fail-on` severity / KEV gate for CI | High | S | Turns reports into a merge check without changing scan semantics. |
| Distro-aware base image upgrade hints (current vs latest tag digest) | Medium | M | Makes “Low” base-image bumps more concrete. |

Suggested v2 order: fail-on gate (S), VEX (S), SARIF (S), govulncheck (M), Semgrep (M), digest-aware base image hints (M).

## v3 — portfolio and presentation

| Item | Value | Effort | Why |
| --- | --- | --- | --- |
| HTML executive report | Medium | S | Same data as `report-exec.md`, easier to circulate. |
| CSV export of findings | Medium | S | Spreadsheet triage for large monorepos. |
| Multi-repo portfolio rollup | High | L | One posture view across many GitLab projects. |
| Signed SBOM / report attestations | Medium | M | Supply-chain consumers can verify origin. |
| Policy-as-code allowlists with expiry | Medium | M | Controlled exceptions without silent suppressions. |
| Windows container image variant | Low | M | Only needed if scanning Windows containers becomes a requirement. |

Suggested v3 order: CSV (S), HTML (S), policy allowlists (M), attestations (M), portfolio rollup (L).

## Non-goals for the near term

- Replacing Trivy’s vulnerability matching engine
- Runtime agents or host EDR
- Automatic dependency upgrades or pull-request bots
- Applying proposed patches back into the scanned tree
