#!/usr/bin/env bash
# The combined local build/deploy flow has been retired.
set -euo pipefail
cat >&2 <<'MESSAGE'
The local build-and-deploy helper is no longer supported.
Use a reviewed release from the AWS Serverless Application Repository, or the
hosted publish workflow, which builds before acquiring AWS publishing credentials.
See README.md for installation instructions.
MESSAGE
exit 1
