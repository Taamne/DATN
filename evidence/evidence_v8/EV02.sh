#!/bin/bash
source /tmp/ev_header.sh
clear
H 'DATN LAB — EV02 BASELINE'
echo 'Run: EVID-20261202 | victim baseline'
echo
S '[BASELINE EVENTS]'
C 'jq select login_success/token_issued | tail -2'
docker exec web-attk-identity-session-hijacking.victim-portal.student jq -r 'select(.event_type=="login_success" or .event_type=="token_issued") | "\(.event_type) src=\(.src_ip) jti=\(.jti)"' /var/log/datn/app.jsonl | tail -2
echo
S '[VICTIM TOKEN FILE]'
C 'ls -l /home/ubuntu/victim.jwt'
docker exec web-attk-identity-session-hijacking.victim.student ls -l /home/ubuntu/victim.jwt
echo
echo 'Expected: baseline login/token from 172.26.0.4'
