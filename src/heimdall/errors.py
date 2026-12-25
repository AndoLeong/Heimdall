"""Typed errors for Heimdall."""


class HeimdallError(Exception):
    """Base error for recoverable scanner failures."""


class ConfigError(HeimdallError):
    """Invalid CLI or environment configuration."""


class ArchiveSafetyError(HeimdallError):
    """Archive extraction violated a safety guard."""


class DownloadSafetyError(HeimdallError):
    """A redirected download was blocked by SSRF or size guards."""


class TrivyError(HeimdallError):
    """Trivy invocation failed."""
