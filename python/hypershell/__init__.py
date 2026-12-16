"""Python client for the verified Hypershell runtime."""

import sys

from ._version import VERSION as __version__
from .errors import CleanupError, HypershellError, ProtocolError, RuntimeUnavailable

if sys.platform == "darwin":
    from ._runtime import RuntimeMissingError, RuntimeValidationError, verified_runtime
    from .client import bundled_runtime_path, macos_install_hint

    try:
        with verified_runtime(bundled_runtime_path(), __version__):
            pass
    except RuntimeMissingError as exc:
        raise RuntimeUnavailable(f"{exc}. {macos_install_hint()}") from exc
    except RuntimeValidationError as exc:
        raise RuntimeUnavailable(str(exc)) from exc

from .executor import Executor
from .job import Job, OutputBatch, OutputChunk
from .result import Result
from .sandbox import Sandbox

__all__ = ["__version__", "Sandbox", "Executor", "Job", "OutputBatch", "OutputChunk",
           "Result", "HypershellError", "ProtocolError", "RuntimeUnavailable", "CleanupError"]
