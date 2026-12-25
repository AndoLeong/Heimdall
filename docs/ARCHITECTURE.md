# Heimdall architecture

Heimdall is a thin, typed Python CLI that orchestrates Trivy and then applies deterministic enrichment and reporting. The Docker image pins Trivy, runs as a non-root user, and exposes three well-known paths: `/src` (read-only source), `/cache` (persistent DB and feed cache), and `/out` (reports).

## Pipeline stages

1. **Discover** manifests, lockfiles, Dockerfiles, scripts, and archives under the source root. Discovery skips VCS and dependency-cache directories such as `.git` and `node_modules`.
2. **Extract nested archives** (`.zip`, `.tar`, `.tar.gz` / `.tgz`, `.jar`, `.war`, `.ear`, `.whl`, and `docker save` tarballs) into an isolated scratch directory under the cache. Each extracted tree is scanned separately. Findings are rewritten to the nested display path, for example `vendor/app.zip!/lib/foo.jar`.
3. **Static download inspection** reads Dockerfiles and shell/PowerShell scripts for `curl`, `wget`, `ADD https://…`, and `Invoke-WebRequest`. Each hit records whether the command follows redirects, whether the version or digest is pinned, and whether a checksum check is nearby.
4. **Trivy filesystem scan** of `/src` with vulnerability and misconfiguration scanners, plus CycloneDX SBOM generation.
5. **Optional image scans** when `--image` or `--pull-base-images` is set. Base image names come from Dockerfile `FROM` lines.
6. **Optional download fetch** when `--fetch-downloads` is set. Artifacts land in scratch space, SHA-256 is recorded, and the artifact is scanned.
7. **Normalize** Trivy JSON into Heimdall findings: package, versions, CVSS, CWE, source path, direct vs transitive, runtime vs development.
8. **Enrich** CVEs with CISA KEV membership and FIRST EPSS 30-day probability. Translate CVSS vectors and CWE IDs into plain English. Assign a rule-based fix difficulty.
9. **Propose fixes** by reading editable manifests and Dockerfiles in the source tree. Heimdall emits deterministic before/after snippets and a unified patch for unique matches, and records `patched`, `snippet-only`, or `manual` on each finding.
10. **Report** `sbom.cdx.json`, `findings.json`, `report-dev.md`, `report-exec.md`, `proposed-fixes.md`, and `proposed-fixes.patch`.

`heimdall rescan-sbom` skips discovery and archive extraction. It asks Trivy to re-evaluate an existing CycloneDX SBOM against the current vulnerability DB, then runs the same enrichment and reporting stages. Because no source tree is mounted, proposed-fix outputs mark findings as manual review and the patch stays empty.

## Security model

- **Read-only source.** Host wrappers mount the target folder at `/src` with `readonly`. The container never writes into the project tree. Proposed patches are written only under `/out`.
- **Non-root runtime.** The image creates uid `10001` (`heimdall`) and drops to that user before the entrypoint. Host wrappers make the output directory writable by that uid.
- **No unexpected network pulls.** Default scans do not pull images and do not fetch URLs found in scripts. Those actions require explicit flags.
- **Archive guards.** Extraction rejects path traversal (zip-slip), symlink or hardlink escapes, and enforces max nesting depth, max extracted bytes, and max file count. `docker save` tarballs are scanned as images rather than unpacked as ordinary folders.
- **Download guards.** Opt-in fetches allow only `http`/`https`, reject embedded credentials, resolve DNS and block private, loopback, link-local, multicast, and metadata addresses, follow redirects manually up to a cap, and abort when the size or timeout limit is hit.
- **Scratch isolation.** Extraction and downloads use a temporary directory under `/cache` that is deleted at the end of the scan.

## Enrichment data flow

```
CVE IDs from findings
        │
        ├─► CISA KEV JSON  ─► /cache/enrichment/kev.json
        │         │
        │         └─► kev=true/false, dateAdded, requiredAction
        │
        └─► FIRST EPSS CSV.gz ─► /cache/enrichment/epss_scores-current.csv.gz
                  │
                  └─► epss probability + percentile

CVSS vector ─► entry point, preconditions, impact
CWE IDs     ─► curated mechanism, else advisory summary
versions    ─► Low / Medium / High fix difficulty
```

Refresh policy:

- Online mode downloads KEV and EPSS and updates the cache.
- If a download fails and a cache file exists, Heimdall uses the cache and marks status `cached`.
- `--offline` never contacts the feeds. Cache hits are marked `offline`; misses are marked `unavailable`.
- A scan still completes when enrichment is unavailable. `findings.json` and both Markdown reports record the status.

Trivy DB updates follow the same cache directory (`/cache/trivy`). `--skip-db-update` or `--offline` requires an existing DB.

## Determinism

Findings are sorted by severity, CVE, package, and path. JSON is written with sorted keys. Report grouping uses stable path order. Enrichment lookups are exact CVE matches. Fix difficulty and CVSS/CWE translation are pure functions of the finding fields. Proposed edits use the same inputs: unique manifest matches, the highest required fixed version across CVEs for one package, and no invented versions, tags, or checksums.

## Direct vs transitive and scope

Heimdall parses common manifests (`pom.xml`, `package.json`, `requirements*.txt`, `pyproject.toml`, `go.mod`, `Cargo.toml`) to mark direct dependencies and development scope. Packages that appear only in a lockfile or nested archive are treated as transitive when a sibling manifest listed other direct names. Dockerfile `EXPOSE` ports are attached as network-exposure context.
