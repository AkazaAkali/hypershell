"""Errors reported by the runtime and by the Python transport."""

from typing import Any


class HypershellError(Exception):
    """A control/runtime failure, distinct from a nonzero workload exit."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "infrastructure",
        exit_code: int = 125,
        details: Any = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code
        self.details = details


class ProtocolError(HypershellError):
    def __init__(self, message: str, *, details: Any = None) -> None:
        super().__init__(message, code="protocol_error", details=details)


class RuntimeUnavailable(HypershellError):
    def __init__(self, message: str, *, code: str = "runtime_missing", details: Any = None) -> None:
        super().__init__(message, code=code, details=details)


class CleanupError(HypershellError):
    def __init__(self, message: str, *, details: Any = None) -> None:
        super().__init__(message, code="cleanup_failed", details=details)
