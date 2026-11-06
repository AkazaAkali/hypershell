"""PEP 517 backend which bundles only an explicitly built native release.

Loading metadata never imports hypershell, so the import-time binary check
cannot prevent building the package that supplies that binary. An sdist carries
the verified release and its digest/target manifest; no compiler runs in pip.
"""

import hashlib
import json
import os
from pathlib import Path
import runpy
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parents[1]


def native_identity():
    return runpy.run_path(str(ROOT / "hypershell/_platform.py"))["native_identity"]()


def native_release_target():
    return native_identity()[0]


def native_wheel_platform():
    return native_identity()[1]


def stage_release(source=None):
    validator = runpy.run_path(str(ROOT / "hypershell/_runtime.py"))
    target = native_release_target()
    version = runpy.run_path(str(ROOT / "hypershell/_version.py"))["VERSION"]
    if (ROOT / "VERSION").read_text().strip() != version:
        raise RuntimeError("packaging VERSION and SDK VERSION differ")
    expected = validator["expected_runtime_version"](version)
    cargo = ROOT.parent / "Cargo.toml"
    destination = ROOT / "hypershell/bin/hypershell"
    manifest_path = destination.with_name("runtime-origin.json")
    if cargo.is_file():
        package = tomllib.loads(cargo.read_text())["workspace"]["package"]
        if package["version"] != expected:
            raise RuntimeError("Cargo runtime version and SDK VERSION differ")
        release = ROOT.parent / "target" / target / "release/hypershell"
        if source is not None and Path(source).absolute() != release:
            raise RuntimeError(f"only the repository native release may be staged: {release}")
        source = release
    else:
        # A source distribution is deliberately self-contained. Its origin
        # manifest is an integrity check, not publisher authentication.
        source = destination
        try:
            manifest = json.loads(manifest_path.read_text())
        except (OSError, ValueError) as exc:
            raise RuntimeError("sdist has no verified native release manifest") from exc
        if manifest.get("target") != target or manifest.get("profile") != "release" \
                or manifest.get("runtime_version") != expected:
            raise RuntimeError("sdist runtime origin does not match the required native release")
    try:
        with validator["verified_runtime"](source, version) as runtime_fd:
            digest = hashlib.sha256()
            destination.parent.mkdir(exist_ok=True)
            fd, temporary = tempfile.mkstemp(prefix=".hypershell-stage-", dir=destination.parent)
            try:
                with os.fdopen(fd, "wb") as output:
                    cursor = 0
                    while chunk := os.pread(runtime_fd, 1_048_576, cursor):
                        output.write(chunk)
                        digest.update(chunk)
                        cursor += len(chunk)
                    output.flush()
                    os.fchmod(output.fileno(), 0o755)
                if not cargo.is_file() and digest.hexdigest() != manifest.get("sha256"):
                    raise RuntimeError("sdist runtime digest differs from its release manifest")
                os.replace(temporary, destination)
            finally:
                Path(temporary).unlink(missing_ok=True)
    except (OSError, validator["RuntimeValidationError"]) as exc:
        hint = ""
        cause = exc
        while isinstance(cause, validator["RuntimeValidationError"]) and cause.__cause__ is not None:
            cause = cause.__cause__
        if cargo.is_file() and isinstance(exc, validator["RuntimeValidationError"]) \
                and isinstance(cause, FileNotFoundError):
            try:
                source.lstat()
            except FileNotFoundError:
                hint = f"; run cargo build --release --target {target} first"
            except OSError:
                pass  # An inaccessible path is not evidence of a missing build.
        raise RuntimeError(f"cannot bundle native release {source}: {exc}{hint}") from exc
    manifest_path.write_text(json.dumps({"target": target, "profile": "release",
                                        "runtime_version": expected,
                                        "sha256": digest.hexdigest()}, sort_keys=True) + "\n")
    manifest_path.chmod(0o644)
    return destination


def build_wheel(wheel_directory, config_settings=None, metadata_directory=None):
    stage_release()
    runpy.run_path(str(ROOT / "tools/stage_notices.py"))["stage"](ROOT)
    return _build_meta().build_wheel(wheel_directory, config_settings, metadata_directory)


def build_editable(wheel_directory, config_settings=None, metadata_directory=None):
    stage_release()
    runpy.run_path(str(ROOT / "tools/stage_notices.py"))["stage"](ROOT)
    return _build_meta().build_editable(wheel_directory, config_settings, metadata_directory)


def build_sdist(sdist_directory, config_settings=None):
    stage_release()
    runpy.run_path(str(ROOT / "tools/stage_notices.py"))["stage"](ROOT)
    return _build_meta().build_sdist(sdist_directory, config_settings)


def _build_meta():
    from setuptools import build_meta
    return build_meta


def _stage_notices():
    """Generate license notices before metadata is built.

    ``license-files`` in pyproject.toml references files produced by
    ``stage_notices``; metadata hooks run before ``build_*``, so without this
    setuptools warns that the patterns match nothing on a clean checkout.
    """
    runpy.run_path(str(ROOT / "tools/stage_notices.py"))["stage"](ROOT)


def get_requires_for_build_wheel(config_settings=None):
    _stage_notices()
    return _build_meta().get_requires_for_build_wheel(config_settings)


def get_requires_for_build_editable(config_settings=None):
    _stage_notices()
    return _build_meta().get_requires_for_build_editable(config_settings)


def get_requires_for_build_sdist(config_settings=None):
    return _build_meta().get_requires_for_build_sdist(config_settings)


def prepare_metadata_for_build_wheel(metadata_directory, config_settings=None):
    _stage_notices()
    return _build_meta().prepare_metadata_for_build_wheel(metadata_directory, config_settings)


def prepare_metadata_for_build_editable(metadata_directory, config_settings=None):
    _stage_notices()
    return _build_meta().prepare_metadata_for_build_editable(metadata_directory, config_settings)
