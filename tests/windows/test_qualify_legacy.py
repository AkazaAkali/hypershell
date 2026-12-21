import unittest

from qualify_legacy import no_psec, verified_selection


class LegacyAcceptanceGateTests(unittest.TestCase):
    def test_only_explicit_false_from_real_baseline_counts(self):
        for value, expected in [(False, True), (True, False), (0, False), (None, False)]:
            with self.subTest(value=value):
                self.assertIs(no_psec({
                    "backend": "windows.mxc",
                    "probe": {"details": {"psec_api_present": value}},
                }), expected)
        self.assertFalse(no_psec({"backend": "windows.legacy", "probe": {
            "details": {"psec_api_present": False},
        }}))
        self.assertFalse(no_psec({"backend": "windows.mxc", "probe": None}))

    def test_requires_scoped_legacy_controls_with_no_workload_launched(self):
        for backend, workspace_acl, direct_network, network, executed, compiled, expected in [
            ("windows.legacy", "native", "native", "partial", False, True, True),
            ("windows.mxc", "native", "native", "partial", False, True, False),
            ("windows.legacy", "unsupported", "native", "partial", False, True, False),
            ("windows.legacy", "native", "unsupported", "partial", False, True, False),
            ("windows.legacy", "native", "native", "unsupported", False, True, False),
            ("windows.legacy", "native", "native", "partial", True, True, False),
            ("windows.legacy", "native", "native", "partial", False, False, False),
        ]:
            with self.subTest(backend=backend, workspace_acl=workspace_acl,
                              direct_network=direct_network, network=network,
                              executed=executed, compiled=compiled):
                self.assertIs(verified_selection({
                    "execution_enforcement": {"backend": backend, "controls": {
                        "identity": "native", "filesystem": "partial", "network": network,
                        "windows.legacy.workspace_acl": workspace_acl,
                        "windows.legacy.direct_network": direct_network,
                    }},
                    "workload_executed": executed,
                    "execution_policy_compiled": compiled,
                }), expected)


if __name__ == "__main__":
    unittest.main()
