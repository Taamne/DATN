#!/bin/bash
source /tmp/ev_header.sh
clear
H 'DATN LAB — EV12 DETECTION'
echo 'Run: EVID-20261202'
echo
C 'python3 detector/detect.py'
docker exec web-attk-identity-session-hijacking.monitor.student python3 /home/ubuntu/detector/detect.py
echo
echo 'Expected: 1 incident Critical, 5 alert'
