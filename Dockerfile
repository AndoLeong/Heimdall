FROM python:3.12-slim-bookworm

ARG TRIVY_VERSION=0.77.0

LABEL org.opencontainers.image.title="Heimdall" \
      org.opencontainers.image.description="Folder-first SBOM and CVE scanner" \
      org.opencontainers.image.version="1.1.0" \
      org.opencontainers.image.licenses="MIT"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    HEIMDALL_SRC=/src \
    HEIMDALL_OUT=/out \
    HEIMDALL_CACHE=/cache \
    TRIVY_CACHE_DIR=/cache/trivy

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

# Pin Trivy by version and SHA-256 for the two common Linux architectures.
RUN set -eux; \
    arch="$(uname -m)"; \
    case "${arch}" in \
      x86_64|amd64) \
        TRIVY_ARCH="Linux-64bit"; \
        TRIVY_SHA256="c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6"; \
        ;; \
      aarch64|arm64) \
        TRIVY_ARCH="Linux-ARM64"; \
        TRIVY_SHA256="fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595"; \
        ;; \
      *) echo "unsupported architecture=${arch}" >&2; exit 1 ;; \
    esac; \
    curl -fsSL -o /tmp/trivy.tar.gz \
      "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_${TRIVY_ARCH}.tar.gz"; \
    echo "${TRIVY_SHA256}  /tmp/trivy.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy; \
    rm -f /tmp/trivy.tar.gz; \
    trivy --version

WORKDIR /opt/heimdall
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir .

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin heimdall \
    && mkdir -p /src /cache /out /tmp/heimdall \
    && chown -R heimdall:heimdall /cache /out /tmp/heimdall /home/heimdall

USER heimdall
WORKDIR /home/heimdall

VOLUME ["/cache"]
ENTRYPOINT ["heimdall"]
CMD ["scan"]
