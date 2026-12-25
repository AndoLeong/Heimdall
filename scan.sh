#!/usr/bin/env bash
# Host wrapper: mount the target folder read-only and persist the Trivy/KEV/EPSS cache.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
IMAGE="${HEIMDALL_IMAGE:-heimdall:local}"
VOLUME="${HEIMDALL_CACHE_VOLUME:-heimdall-cache}"

usage() {
  cat <<'EOF'
Usage: scan.sh [TARGET_DIR] [heimdall scan flags...]

Mounts TARGET_DIR (default: current directory) read-only at /src, attaches the
named Docker volume heimdall-cache at /cache, and writes reports to ./heimdall-out
(or $HEIMDALL_OUT).

Examples:
  ./scan.sh
  ./scan.sh /path/to/project --pull-base-images
  ./scan.sh . --fetch-downloads
  ./scan.sh . rescan-sbom /out/sbom.cdx.json
EOF
}

if [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
  usage
  exit 0
fi

TARGET="."
if [[ $# -gt 0 && "${1}" != -* && "${1}" != "scan" && "${1}" != "rescan-sbom" ]]; then
  TARGET="$1"
  shift
fi

if [[ ! -d "${TARGET}" ]]; then
  echo "scan.sh: target directory not found: ${TARGET}" >&2
  exit 2
fi

TARGET_ABS="$(cd "${TARGET}" && pwd)"
OUT_DIR="${HEIMDALL_OUT:-${PWD}/heimdall-out}"
mkdir -p "${OUT_DIR}"
OUT_ABS="$(cd "${OUT_DIR}" && pwd)"
# The image runs as uid 10001; the bind-mounted output dir must be writable by that user.
chmod a+rwx "${OUT_ABS}"

if ! docker image inspect "${IMAGE}" >/dev/null 2>&1; then
  echo "scan.sh: building ${IMAGE} from ${ROOT}" >&2
  docker build -t "${IMAGE}" "${ROOT}"
fi

docker volume create "${VOLUME}" >/dev/null

DOCKER_ARGS=(
  --rm
  --mount "type=bind,src=${TARGET_ABS},dst=/src,readonly"
  --mount "type=volume,src=${VOLUME},dst=/cache"
  --mount "type=bind,src=${OUT_ABS},dst=/out"
)

# Re-scan needs the SBOM path visible inside the container. If the caller passed
# a host path, bind-mount its directory read-only at /sbom and rewrite the arg.
CMD=("scan")
if [[ $# -gt 0 && "${1}" == "rescan-sbom" ]]; then
  shift
  SBOM_HOST="${1:-${OUT_ABS}/sbom.cdx.json}"
  if [[ $# -gt 0 ]]; then
    shift
  fi
  if [[ ! -f "${SBOM_HOST}" ]]; then
    echo "scan.sh: SBOM not found: ${SBOM_HOST}" >&2
    exit 2
  fi
  SBOM_ABS="$(cd "$(dirname "${SBOM_HOST}")" && pwd)/$(basename "${SBOM_HOST}")"
  SBOM_DIR="$(dirname "${SBOM_ABS}")"
  SBOM_BASE="$(basename "${SBOM_ABS}")"
  DOCKER_ARGS+=(--mount "type=bind,src=${SBOM_DIR},dst=/sbom,readonly")
  CMD=("rescan-sbom" "/sbom/${SBOM_BASE}")
elif [[ $# -gt 0 && "${1}" == "scan" ]]; then
  shift
  CMD=("scan" "$@")
  set --
fi

if [[ "${CMD[0]}" == "scan" && $# -gt 0 ]]; then
  CMD=("scan" "$@")
fi

docker run "${DOCKER_ARGS[@]}" "${IMAGE}" "${CMD[@]}"
