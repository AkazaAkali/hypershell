"""Build an SDK-only wheel or a macOS wheel with its native Runtime."""

from pathlib import Path
import runpy
import tempfile

_backend = runpy.run_path(str(Path(__file__).resolve().parent / "tools/_build_backend.py"))
_bundle_runtime = _backend["bundles_native_runtime"]()
_platform = _backend["native_wheel_platform"]() if _bundle_runtime else "any"

from setuptools import Distribution, setup
from setuptools.command.sdist import sdist
from setuptools.command.bdist_wheel import bdist_wheel


def stage_runtime():
    _backend["stage_release"]()
    _backend["_stage_notices"]()


class RuntimeDistribution(Distribution):
    def has_ext_modules(self):
        return True

    def parse_config_files(self, *args, **kwargs):
        super().parse_config_files(*args, **kwargs)
        self.metadata.license_files.extend(_backend["NATIVE_NOTICES"])


class SDKWheel(bdist_wheel):
    def finalize_options(self):
        if self.plat_name is not None and self.plat_name != _platform:
            raise RuntimeError(f"wheel platform must match the release platform {_platform}")
        super().finalize_options()
        self.plat_name = _platform

    def get_tag(self):
        return "py3", "none", _platform

    def run(self):
        if self.skip_build:
            raise RuntimeError("release wheels cannot reuse an unchecked --skip-build tree")
        if _bundle_runtime:
            stage_runtime()
        # An earlier build in this checkout may have copied a bundled Runtime
        # into setuptools' build or wheel directory. Use clean staging paths.
        with tempfile.TemporaryDirectory(prefix="hypershell-wheel-") as directory:
            build = self.reinitialize_command("build", reinit_subcommands=True)
            build.build_lib = str(Path(directory) / "lib")
            self.bdist_dir = str(Path(directory) / "wheel")
            super().run()


class SDKSdist(sdist):
    def run(self):
        if _bundle_runtime:
            stage_runtime()
        super().run()

    def make_distribution(self):
        if not _bundle_runtime:
            # setuptools can read an old SOURCES.txt with filenames from the
            # formerly bundled Linux build, even when MANIFEST.in omits them.
            self.filelist.files[:] = [name for name in self.filelist.files
                                      if not is_native_asset(Path(name))]
            self.filelist.sort()
            self.filelist.remove_duplicates()
            egg_info = self.get_finalized_command("egg_info")
            sources = Path(egg_info.egg_info) / "SOURCES.txt"
            egg_info.write_file("manifest file", str(sources), "\n".join(self.filelist.files) + "\n")
        super().make_distribution()


def is_native_asset(path):
    return (path.parts[:2] == ("hypershell", "bin")
            or path.parts[:1] == ("licenses",)
            or path.name in _backend["NATIVE_NOTICES"])


if _bundle_runtime:
    setup(distclass=RuntimeDistribution,
          cmdclass={"bdist_wheel": SDKWheel, "sdist": SDKSdist},
          package_data={"hypershell": ["bin/" + _backend["runtime_filename"](), "bin/runtime-origin.json"]})
else:
    setup(cmdclass={"bdist_wheel": SDKWheel, "sdist": SDKSdist})
