#!/bin/sh
# Builds a throwaway repo with fake secrets in /tmp/leakplan-demo and runs leakplan on it.
set -e
rm -rf /tmp/leakplan-demo
python -c "from leakplan.demo import build; print(build('/tmp/leakplan-demo'))"
leakplan /tmp/leakplan-demo/shop-api --md "$(dirname "$0")/plan.md" --json "$(dirname "$0")/plan.json" --fail-on none
