# Changelog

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
