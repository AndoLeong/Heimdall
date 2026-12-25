# Changelog

## 1.1.0 — 2026-12-25

- Generate `proposed-fixes.md` and `proposed-fixes.patch` during folder scans
- Propose unique, formatting-preserving edits for `requirements*.txt`, `pyproject.toml`, `package.json`, `pom.xml`, `go.mod`, and Dockerfiles
- Merge multiple CVEs for the same package to the highest required fixed version
- Keep `/src` read-only; omit ambiguous, major-version, nested-archive, and unfixed items from the patch
- Record proposal status on each finding and link the new outputs from `report-dev.md`

## 1.0.0 — 2026-12-25

Initial Heimdall v1 foundation.

- Docker image with pinned Trivy 0.77.0, Python 3.12 CLI, and non-root runtime
- Folder-first scan of manifests, lockfiles, Dockerfiles, scripts, and nested archives
- Zip-slip, symlink-escape, depth, size, and file-count guards
- Static redirected-download reporting and opt-in `--fetch-downloads` with SSRF controls
- Opt-in `--image` and `--pull-base-images`
- `rescan-sbom` for fast CVE refresh against an existing CycloneDX SBOM
- CISA KEV and FIRST EPSS enrichment with cache and offline fallback
- CVSS attack-angle translation, CWE exploitability mapping, and fix difficulty ratings
- Outputs: `sbom.cdx.json`, `findings.json`, `report-dev.md`, `report-exec.md`
- `scan.sh`, `scan.ps1`, GitLab CI example, and local `scripts/check.sh`
