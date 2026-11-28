#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
if [ -e out ]; then
  echo "The out directory already exists; choose a fresh example directory." >&2
  exit 2
fi
pcp build --base-dir base --candidate-dir candidate --output-dir out/package \
  --policy policy.yaml --base-kind toy-python-project \
  --base-identifier minimal-divide-example --test-command \
  "python -m pytest tests/test_core.py --junitxml=test_unit.xml" \
  --report-path test_unit.xml --producer pcp-example --language python
pcp verify out/package --policy policy.yaml --output out/verification_report.json
