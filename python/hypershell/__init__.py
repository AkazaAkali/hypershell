"""Python client with a verified, package-local native runtime."""

from pathlib import Path

from ._version import VERSION as __version__
from ._runtime import RuntimeValidationError, verified_runtime
from .errors import RuntimeUnavailable

try:
    with verified_runtime(Path(__file__).resolve().parent / "bin" / "hypershell", __version__):
        pass
except RuntimeValidationError as exc:
    raise RuntimeUnavailable(str(exc)) from exc

from .errors import CleanupError, HypershellError, ProtocolError
from .executor import Executor
from .result import Result
from .sandbox import Sandbox

__all__ = ["__version__", "Sandbox", "Executor", "Result", "HypershellError",
           "ProtocolError", "RuntimeUnavailable", "CleanupError"]
