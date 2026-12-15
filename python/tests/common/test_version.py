"""SDK and native runtime version mapping."""

import pytest

from hypershell._runtime import expected_runtime_version


@pytest.mark.parametrize("sdk,expected", [
    ("2.0.0a1", "2.0.0-alpha.1"), ("1.2.3b4", "1.2.3-beta.4"),
    ("1.2.3rc2", "1.2.3-rc.2"), ("1.2.3", "1.2.3"),
])
def test_sdk_and_rust_version_mapping(sdk, expected):
    assert expected_runtime_version(sdk) == expected
