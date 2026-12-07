#!/bin/bash
source /tmp/ev_header.sh
clear
H 'DATN LAB — EV14 CONTAINMENT RESULT'
echo 'Run: EVID-20261202 | incident INC-1ecf8717'
echo
C 'python3 -c ... response_report.json'
docker exec -i web-attk-identity-session-hijacking.monitor.student python3 - <<'PY'
import json
d=json.load(open('/home/ubuntu/incident/response_report.json'))
r=d['results'][0]
print('incident:',r['incident_id'])
for a in r['actions']:
    print('%-24s status=%-7s count=%s ip=%s old=%s' % (
        a['action'], a['status'], a.get('count','0'), a.get('ip','-'), a.get('old_rule','-')))
PY
echo
echo 'Expected: 4/4 actions success'
