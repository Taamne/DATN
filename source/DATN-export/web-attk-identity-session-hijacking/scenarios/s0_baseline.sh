#!/bin/bash
# S0 - clean baseline: only the victim (172.26.0.4) legitimate traffic.
set -u
source "$(dirname "$0")/common.sh"

out=$(begin_result S0)
reset_lab
run_detect "$out"
save_meta "$out" S0 benign "0 alert, 0 incident" \
    '{"incidents":0,"alerts":0,"severity":null}'
