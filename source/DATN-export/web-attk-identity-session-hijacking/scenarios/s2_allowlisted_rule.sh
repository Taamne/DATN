#!/bin/bash
# S2 - benign: create a forwarding rule that is already in the allowlist.
# Uses the victim's own session so no login anomaly is introduced.
set -u
source "$(dirname "$0")/common.sh"

out=$(begin_result S2)
reset_lab
docker exec -i "$VICTIM" bash -s <<'EOS'
set -e
curl -s -o /dev/null -b /home/ubuntu/victim.jar -c /home/ubuntu/victim.jar \
    -X POST 'http://172.26.0.2:8000/mail/forward' \
    --data-urlencode 'target=user01.archive@datn.local'
EOS
run_detect "$out"
save_meta "$out" S2 benign "0 mailbox alert, 0 incident" \
    '{"incidents":0,"alerts":0}'
