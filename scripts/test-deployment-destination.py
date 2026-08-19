import os
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent


class DestinationTest(unittest.TestCase):
    def run_upload(self, *, account="123456789012", region="us-east-2", yes=True, extra="", answer="n\n"):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)
            (path / "aws").write_text("""#!/usr/bin/env python3
import os, sys
from pathlib import Path
args = sys.argv[1:]
if args[:2] == ['sts', 'get-caller-identity']:
    print(os.environ['TEST_ACCOUNT'])
elif args[:3] == ['configure', 'get', 'region']:
    print(os.environ['TEST_REGION'])
elif args[:2] != ['secretsmanager', 'describe-secret']:
    with Path(os.environ['TEST_LOG']).open('a') as log:
        log.write(' '.join(args[:2]) + '\\n')
""")
            (path / "aws").chmod(0o755)
            (path / "key.pem").write_text("test-key")
            (path / "env").write_text(f"""APP_ID=123
APP_ID_PARAMETER=/test/id
APP_PRIVATE_KEY_FILE={path / 'key.pem'}
APP_PRIVATE_KEY_SECRET_NAME=test/key
GITHUB_WEBHOOK_SECRET=test-secret
WEBHOOK_SECRET_PARAMETER=/test/hook
EXPECTED_AWS_ACCOUNT_ID=123456789012
EXPECTED_AWS_REGION=us-east-2
{extra}""")
            environment = {**os.environ, "PATH": f"{path}:{os.environ['PATH']}", "ENV_FILE": str(path / "env"),
                "AWS_REGION": region, "AWS_DEFAULT_REGION": region, "TEST_ACCOUNT": account,
                "TEST_REGION": region, "TEST_LOG": str(path / "writes")}
            result = subprocess.run(["bash", str(ROOT / "scripts/deploy-secrets.sh"), *(["--yes"] if yes else [])],
                env=environment, input=answer, capture_output=True, text=True)
            writes = (path / "writes").read_text().splitlines() if (path / "writes").exists() else []
            return result, writes

    def test_wrong_account_and_region_never_write(self):
        for options in ({"account": "999999999999"}, {"region": "us-west-2"}):
            result, writes = self.run_upload(**options)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(writes, [])

    def test_matching_destination_requires_confirmation(self):
        result, writes = self.run_upload(yes=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(writes, [])

    def test_explicit_confirmation_allows_expected_writes(self):
        result, writes = self.run_upload()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(writes, ["ssm put-parameter", "ssm put-parameter", "secretsmanager put-secret-value"])

    def test_shell_configuration_is_not_executed(self):
        result, writes = self.run_upload(extra="STACK_NAME=$(echo unexpected)\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(writes, [])


if __name__ == "__main__":
    unittest.main()
