#!/bin/bash
# S1 - benign: user01 logs in from a new IP/User-Agent and does nothing else.
set -u
source "$(dirname "$0")/common.sh"

out=$(begin_result S1)
reset_lab
docker exec -i "$ATTACKER" bash -s <<'EOS'
set -e
BASE=http://172.26.0.2:8000
curl -s -o /dev/null -c /tmp/s1.jar -A 'Mozilla/5.0 DATN-S1' \
    -X POST "$BASE/login" \
    --data-urlencode 'username=user01@datn.local' \
    --data-urlencode 'password=Us3r01_DATN!2026'
EOS
run_detect "$out"
save_meta "$out" S1 benign "Low, 0 incident" \
    '{"incidents":0,"severity":"low"}'
