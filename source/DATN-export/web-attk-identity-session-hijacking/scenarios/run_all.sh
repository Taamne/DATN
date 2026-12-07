#!/bin/bash
# Run S0-S5 sequentially, then evaluate the collected results.
set -u
ROOT_DIR=$(cd "$(dirname "$0")/.." && pwd)
source "$ROOT_DIR/scenarios/common.sh"

mkdir -p "$ROOT_DIR/results"
for scenario in s0_baseline s1_new_login s2_allowlisted_rule \
                s3_full_chain s4_token_first s5_truncated; do
    echo "===== $scenario ====="
    bash "$ROOT_DIR/scenarios/$scenario.sh" || echo "scenario $scenario failed"
done

run_stoplab "$LAB" >/dev/null 2>&1 || true
python3 "$ROOT_DIR/lab/monitor/detector/detect.py" --eval "$ROOT_DIR/results"
