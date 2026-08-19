"""Check the secret-name parameter and generated IAM resource together."""
import fnmatch
from pathlib import Path
import re
import unittest


class SecretScopeTest(unittest.TestCase):
    def test_scope_matches_only_the_generated_suffix(self):
        template = (Path(__file__).resolve().parent.parent / "template.yaml").read_text()
        parameter = template.split("  AppPrivateKeySecretName:\n", 1)[1].split("\n  WebhookSecretParameterName:", 1)[0]
        pattern = re.search(r"AllowedPattern: '([^']+)'", parameter)[1]
        for name in ("app/key", "app-key", "app_key.v1"):
            self.assertIsNotNone(re.fullmatch(pattern, name))
        for name in ("app*", "app?", "", "x" * 513):
            self.assertIsNone(re.fullmatch(pattern, name))
        resource = re.search(r"Resource: !Sub (.*:secret:.*)", template)[1]
        resource = resource.replace("${AppPrivateKeySecretName}", "app/key")
        prefix = resource.removesuffix("-??????")
        self.assertTrue(fnmatch.fnmatchcase(prefix + "-Ab12xY", resource))
        self.assertFalse(fnmatch.fnmatchcase(prefix + "-sibling-Ab12xY", resource))
        self.assertFalse(fnmatch.fnmatchcase(prefix + "-short", resource))


if __name__ == "__main__":
    unittest.main()
