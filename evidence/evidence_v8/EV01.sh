#!/bin/bash
source /tmp/ev_header.sh
clear
H 'DATN LAB — EV01 ENVIRONMENT'
echo 'Run: EVID-20261202 | baseline environment'
echo
S '[LAB_NET]'
C 'docker exec attacker hostname -I'
docker exec web-attk-identity-session-hijacking.attacker.student hostname -I
C 'docker exec victim-portal hostname -I'
docker exec web-attk-identity-session-hijacking.victim-portal.student hostname -I
C 'docker exec monitor hostname -I'
docker exec web-attk-identity-session-hijacking.monitor.student hostname -I
echo
S '[PORTAL HEALTH]'
C 'curl http://172.26.0.2:8000/health'
docker exec web-attk-identity-session-hijacking.attacker.student curl -s http://172.26.0.2:8000/health
echo
echo 'Expected: 4 containers; portal health=ok'
