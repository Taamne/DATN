#!/bin/bash
source /tmp/ev_header.sh
clear
H 'DATN LAB — EV11 INVESTIGATION TIMELINE/IOC'
echo 'Run: EVID-20261202'
echo
S '[TIMELINE]'
C 'awk -F, timeline.csv'
docker exec web-attk-identity-session-hijacking.monitor.student sh -c "awk -F, 'NR==1 || /login_success|profile_updated|mailbox_rule_updated|mail_forwarded|debug_sessions_viewed|api_access|password_changed/ {print \$1,\$2,\$5,\$6,\$7,\$8}' /home/ubuntu/incident/timeline.csv | head -12"
echo
S '[INCIDENT SUMMARY]'
C 'python3 -c ... incident_summary.json'
docker exec -i web-attk-identity-session-hijacking.monitor.student python3 - <<'INNER'
import json
d=json.load(open('/home/ubuntu/incident/incident_summary.json'))
i=(d.get('incidents') or [{}])[0]
print('incident_id:',i.get('incident_id'))
print('severity:',i.get('severity'),'risk:',i.get('risk_score'))
print('signals:',','.join(s['type'] for s in i.get('signals',[])))
print('src_ips:',','.join(i.get('src_ips',[])))
print('jti:',','.join(i.get('jti',[])))
INNER
echo
echo 'Expected: timeline + IOC + incident Critical/100'
