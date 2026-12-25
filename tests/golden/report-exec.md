# Heimdall executive risk summary

Generated: `2026-12-25T00:00:00Z`
Overall posture: **Action required**

## Snapshot

- Total findings: 5
- Critical: 1
- High: 2
- Known exploited (CISA KEV): 1
- Unfixed CVEs: 1
- Ecosystems: docker, maven, python
- Exposed container ports: 8080
- Enrichment status: KEV `offline`, EPSS `offline`

Enrichment notes:
- KEV loaded from cache (offline mode)
- EPSS loaded from cache (offline mode)

## Top urgent items

| Severity | ID | Package / source | KEV | EPSS | Attack angle | Exploitability | Fix difficulty |
| --- | --- | --- | --- | --- | --- | --- | --- |
| CRITICAL | CVE-2021-44228 | org.apache.logging.log4j:log4j-core | yes | 0.9750 | Remote over network; unauthenticated; no user interaction; low attack complexity; scope changed (can affect other components); Confidentiality/data leak; Integrity/tampering or code execution; Availability/DoS | CWE-502: Deserialization of untrusted data can instantiate gadgets and execute code. | Low |
| HIGH | Image user should not be 'root' | Dockerfile | unknown | n/a | Unknown (no CVSS vector); Unknown preconditions; See advisory summary | No curated CWE mapping; advisory summary: Running containers as root is discouraged. | Low |
| HIGH | CVE-2099-0001 | com.example:unfixed-lib | no | n/a | Unknown (no CVSS vector); Unknown preconditions; See advisory summary | CWE-400: Uncontrolled resource consumption can exhaust CPU, memory, or disk and cause DoS. | High |

## Fix difficulty overview

- High: 1
- Medium: 1
- Low: 3

Low means a patch or minor bump on a direct dependency or a simple base-image tag bump. Medium means a transitive override or a rebuild onto updated OS packages. High means a major version bump, a base distro migration, or no upstream fix yet.
