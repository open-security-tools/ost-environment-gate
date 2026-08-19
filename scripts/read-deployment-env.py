"""Emit allowlisted literal environment values as NUL-separated key/value pairs."""
import re
import sys
from pathlib import Path

ALLOWED = {
    "STACK_NAME", "POLICY_FILE", "APP_ID", "APP_ID_PARAMETER",
    "APP_PRIVATE_KEY_SECRET_NAME", "APP_PRIVATE_KEY_FILE", "GITHUB_WEBHOOK_SECRET",
    "WEBHOOK_SECRET_PARAMETER", "DEPLOYMENT_REVIEW_QUEUE_URL", "ALARM_TOPIC_ARN",
    "EXPECTED_AWS_ACCOUNT_ID", "EXPECTED_AWS_REGION",
}


def parse(text):
    values = {}
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or key not in ALLOWED or key in values or "\0" in value:
            raise ValueError(f"invalid deployment configuration at line {number}")
        # Values are literal. Shell expansion and executable shell syntax are not supported.
        if re.search(r"[\x00-\x1f]", value) or "$" in value or "`" in value:
            raise ValueError(f"invalid deployment configuration at line {number}")
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1]
        values[key] = value
    return values


if __name__ == "__main__":
    try:
        values = parse(Path(sys.argv[1]).read_text())
        for key, value in values.items():
            sys.stdout.buffer.write(key.encode() + b"\0" + value.encode() + b"\0")
    except (ValueError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        sys.exit(1)
