#!/bin/bash
source /tmp/ev_header.sh
clear
H 'DATN LAB — EV13 EVALUATION S0-S5'
echo 'Run: EVID-20261202'
echo
C 'python3 detector/detect.py --eval results'
cd /home/thanhtam/DATN/DATN-export/web-attk-identity-session-hijacking
python3 lab/monitor/detector/detect.py --eval results
echo
echo 'Expected: S0-S5; Precision 1.00; Recall 1.00'
