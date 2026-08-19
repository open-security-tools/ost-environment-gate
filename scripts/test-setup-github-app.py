import importlib.util
import os
from pathlib import Path
import stat
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("setup_app", ROOT / "scripts/setup-github-app.py")
setup = importlib.util.module_from_spec(spec)
spec.loader.exec_module(setup)


class CredentialFilesTest(unittest.TestCase):
    def test_new_and_existing_files_are_private(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / ".env.prod"
            previous = os.umask(0)
            try:
                setup.update_env_file(path, {"APP_ID": "123"})
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                path.chmod(0o644)
                setup.update_env_file(path, {"GITHUB_WEBHOOK_SECRET": "test-value"})
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
                self.assertEqual(path.read_text(), "APP_ID=123\nGITHUB_WEBHOOK_SECRET=test-value\n")
                self.assertEqual(list(Path(directory).iterdir()), [path])
            finally:
                os.umask(previous)

    def test_diagnostics_report_only_missing_field_names(self):
        with self.assertRaises(setup.SetupError) as error:
            setup.validate_credentials({"pem": "private-pem", "webhook_secret": "private-hook", "client_secret": "private-client"})
        self.assertIn("client_id", str(error.exception))
        self.assertNotIn("private-", str(error.exception))

    def test_custom_env_files_are_ignored(self):
        result = subprocess.run(["git", "check-ignore", ".env.prod", ".env.local"], cwd=ROOT, capture_output=True, text=True, check=True)
        self.assertEqual(set(result.stdout.splitlines()), {".env.prod", ".env.local"})
        self.assertNotEqual(subprocess.run(["git", "check-ignore", ".env.example"], cwd=ROOT, capture_output=True).returncode, 0)


if __name__ == "__main__":
    unittest.main()
