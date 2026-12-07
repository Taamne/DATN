#!/bin/bash
source /tmp/ev_header.sh
clear
H 'DATN LAB — EV10 EVIDENCE HASH & TIMELINE'
echo 'Run: EVID-20261202'
echo
S '[INCIDENT ARTIFACTS]'
C 'sha256sum timeline.csv alerts.log incident_summary.json'
docker exec web-attk-identity-session-hijacking.monitor.student sha256sum /home/ubuntu/incident/timeline.csv /home/ubuntu/incident/alerts.log /home/ubuntu/incident/incident_summary.json
echo
S '[APPLICATION LOG]'
C 'sha256sum app.jsonl'
docker exec web-attk-identity-session-hijacking.victim-portal.student sha256sum /var/log/datn/app.jsonl
echo
S '[TIMELINE HEAD]'
C 'head -n 6 timeline.csv'
docker exec web-attk-identity-session-hijacking.monitor.student head -n 6 /home/ubuntu/incident/timeline.csv
echo
echo 'Expected: artifacts + SHA-256 + timeline'
