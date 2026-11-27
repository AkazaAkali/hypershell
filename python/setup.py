"""Platform wheel metadata: the Python ABI is independent, the ELF is not."""

from pathlib import Path
import runpy

_backend = runpy.run_path(str(Path(__file__).resolve().parent / "tools/_build_backend.py"))
_platform = _backend["native_wheel_platform"]()

from setuptools import Distribution, setup
from setuptools.command.sdist import sdist
from setuptools.command.bdist_wheel import bdist_wheel


def stage_notices():
    runpy.run_path(str(Path(__file__).resolve().parent / "tools/stage_notices.py"))["stage"](Path(__file__).resolve().parent)


class RuntimeDistribution(Distribution):
    def has_ext_modules(self):
        return True


class RuntimeWheel(bdist_wheel):
    def finalize_options(self):
        if self.plat_name is not None and self.plat_name != _platform:
            raise RuntimeError("wheel platform must match the native Runtime")
        super().finalize_options()
        self.root_is_pure = False
        self.plat_name = _platform

    def get_tag(self):
        return "py3", "none", _platform

    def run(self):
        if self.skip_build:
            raise RuntimeError("runtime wheels cannot reuse an unchecked --skip-build tree")
        _backend["stage_release"]()
        stage_notices()
        super().run()


class RuntimeSdist(sdist):
    def run(self):
        _backend["stage_release"]()
        stage_notices()
        super().run()


setup(distclass=RuntimeDistribution,
      cmdclass={"bdist_wheel": RuntimeWheel, "sdist": RuntimeSdist})
