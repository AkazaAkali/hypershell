"""Native macOS legacy build commands."""

import shutil

import pytest


@pytest.mark.parametrize("command", ["bdist_wheel", "sdist"])
def test_legacy_release_commands_validate_before_building(release_tree, legacy_commands, command):
    _, release, _, _ = release_tree
    shutil.copyfile("/usr/bin/true", release)
    release.chmod(0o755)
    instance = legacy_commands[command]()
    instance.skip_build = False
    with pytest.raises(RuntimeError, match="native arm64 Mach-O"):
        instance.run()
