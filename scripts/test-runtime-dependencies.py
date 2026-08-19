import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("runtime_deps", Path(__file__).with_name("check-runtime-dependencies.py"))
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class RuntimeDependenciesTest(unittest.TestCase):
    def test_accepted_versions(self):
        self.assertEqual(module.violations("h2 v0.4.16\nrustls-webpki v0.103.14\nspin v0.9.9\nhyper v1.9.0"), [])

    def test_old_versions_and_runtime_exception_are_rejected(self):
        for package in ("h2 v0.3.27", "h2 v0.4.13", "rustls-webpki v0.101.7", "spin v0.9.8", "hyper v0.14.32", "rsa v0.9.10"):
            self.assertTrue(module.violations(package), package)


if __name__ == "__main__":
    unittest.main()
