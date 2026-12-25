# Heimdall

Heimdall is a lightweight, Docker-packaged SBOM and CVE scanner. The same image runs on a developer laptop (Windows, Linux, macOS) and in GitLab CI. The default scan is **folder-first**: it inspects the mounted source tree, nested archives, Dockerfiles, and scripts, and it does **not** pull images or follow download URLs unless you opt in.

Trivy is pinned in the image. Heimdall adds deterministic enrichment (CISA KEV, FIRST EPSS, CVSS attack-angle translation, CWE exploitability, fix difficulty) and writes both a developer fix report and an executive risk summary.

## What you get

Each scan writes six files to the output directory:

| File | Purpose |
| --- | --- |
| `sbom.cdx.json` | CycloneDX SBOM |
| `findings.json` | Normalized, enriched findings, including proposal status per finding |
| `report-dev.md` | Developer fix report grouped by manifest, archive, or Dockerfile |
| `report-exec.md` | Management summary with urgent items and fix difficulty |
| `proposed-fixes.md` | Human-readable remediation guide with before/after snippets and manual-review notes |
| `proposed-fixes.patch` | Unified diff of deterministic, conflict-free edits against the scanned tree |

Heimdall never writes into the scanned source folder. After reviewing `proposed-fixes.md`, apply the patch from the project root:

```bash
git apply --check heimdall-out/proposed-fixes.patch
git apply heimdall-out/proposed-fixes.patch
```

The patch omits major-version upgrades, nested-archive findings, unfixed CVEs, and any edit that is not a unique match in the source files.

## Prerequisites

- Docker Engine or Docker Desktop
- Ability to build or pull the `heimdall` image

No host Python or Trivy install is required for scanning.

## Build the image

From the repository root:

```bash
docker build -t heimdall:local .
```

## Scan on Linux or macOS

```bash
chmod +x scan.sh
./scan.sh /path/to/project
```

`scan.sh` builds `heimdall:local` if needed, mounts the target folder **read-only** at `/src`, attaches the named volume `heimdall-cache` at `/cache`, and writes reports to `./heimdall-out`.

Repeat runs reuse the Trivy vulnerability DB and KEV/EPSS caches in `heimdall-cache`, so they are much faster than the first run.

## Scan on Windows (PowerShell 5.1+)

```powershell
.\scan.ps1 C:\path\to\project
```

The PowerShell wrapper uses the same mounts, image, and `heimdall-cache` volume as `scan.sh`.

## First run vs cached run

1. **First run** needs network access so Trivy can download its vulnerability database and Heimdall can refresh CISA KEV and FIRST EPSS feeds into `/cache`.
2. **Later runs** reuse `/cache`. Use `--offline` to forbid refresh and rely on the cache. Enrichment never fails the scan: if a feed is unreachable, the report marks KEV/EPSS status as `cached`, `offline`, or `unavailable`.

## Opt-in fuller checks

Default scans stay offline with respect to project artifacts: no image pulls and no download fetching.

```bash
# Scan a specific image (pulls only because you asked)
./scan.sh . --image alpine:3.20

# Extract FROM lines from discovered Dockerfiles and scan those base images
./scan.sh . --pull-base-images

# Follow redirected download URLs (curl -L, wget, ADD https://, Invoke-WebRequest)
# into scratch space, hash them, and scan the artifacts
./scan.sh . --fetch-downloads
```

`--fetch-downloads` enforces a redirect cap, size cap, timeout, and SSRF/private-IP blocking.

## Fast SBOM re-scan

After the CVE database refreshes, re-check an existing CycloneDX SBOM without rebuilding:

```bash
./scan.sh . rescan-sbom ./heimdall-out/sbom.cdx.json
```

Inside the image the equivalent is:

```bash
heimdall rescan-sbom /out/sbom.cdx.json
```

## Environment overrides

| Variable | Meaning |
| --- | --- |
| `HEIMDALL_IMAGE` | Image tag used by `scan.sh` / `scan.ps1` (default `heimdall:local`) |
| `HEIMDALL_CACHE_VOLUME` | Docker volume name (default `heimdall-cache`) |
| `HEIMDALL_OUT` | Host output directory (default `./heimdall-out`) |
| `HEIMDALL_SRC` / `HEIMDALL_CACHE` | Used when invoking the CLI directly |

CLI flags `--src`, `--out`, and `--cache` override those paths. Inside the official image the defaults are `/src`, `/out`, and `/cache`.

## GitLab CI

Copy [`examples/gitlab-ci.yml`](examples/gitlab-ci.yml). It runs the same image, caches the vulnerability DB, and publishes the report and proposed-fix files as artifacts.

## Common errors

| Symptom | Fix |
| --- | --- |
| `trivy binary not found` | Run through `scan.sh` / `scan.ps1` or the Docker image. |
| `Trivy vulnerability DB is missing` | First run needs network, or reuse a populated `heimdall-cache` volume. |
| Docker permission denied | Add your user to the `docker` group or use a Docker Desktop session. |
| `permission denied` writing `/out` | The container runs as uid 10001. `scan.sh` makes the output directory writable; if you invoke Docker yourself, `chmod a+rwx` the host output and cache directories. |
| Empty reports on a huge `node_modules` tree | Heimdall skips `node_modules` during discovery; keep lockfiles in the scanned folder. |
| Archive skipped with a safety message | Zip-slip, symlink escape, depth, size, or file-count guards blocked extraction. See `findings.json`. |
| `--fetch-downloads` blocked a URL | The host resolved to a private, loopback, or metadata address, or the download exceeded the size/redirect cap. |

## Local quality checks

Hosted GitHub Actions minutes are not required. From a clone with Python 3.12+:

```bash
./scripts/check.sh
# or
make check
```

That runs Ruff, `mypy --strict`, pytest, and a Docker image build when Docker is available.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Roadmap](docs/roadmap.md)
- [Changelog](docs/CHANGELOG.md)

## License

MIT. See [LICENSE](LICENSE).
