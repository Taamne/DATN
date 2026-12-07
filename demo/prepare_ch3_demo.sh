#!/usr/bin/env bash
set -euo pipefail

LAB=web-attk-identity-session-hijacking
LT=/home/thanhtam/DATN/labtainer/trunk/scripts/labtainer-student
SRC=/home/thanhtam/DATN/DATN-export/web-attk-identity-session-hijacking
PORTAL=$LAB.victim-portal.student
ATTACKER=$LAB.attacker.student
VICTIM=$LAB.victim.student
MONITOR=$LAB.monitor.student
BASE=http://172.26.0.2:8000
ENV_FILE="$HOME/DATN/.env.telegram"
if [ -f "$ENV_FILE" ]; then
  set -a
  . "$ENV_FILE"
  set +a
fi

wait_portal() {
  for _ in $(seq 1 40); do
    if docker exec "$PORTAL" curl -sf -m 2 "$BASE/health" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "ERROR: portal is not ready" >&2
  return 1
}

wait_baseline() {
  for _ in $(seq 1 60); do
    if docker exec "$VICTIM" test -s /home/ubuntu/victim.jwt >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo "ERROR: victim baseline is not ready" >&2
  return 1
}

if [ "${1:-}" = "--start" ]; then
  export LABTAINER_DIR="${LABTAINER_DIR:-/home/thanhtam/DATN/labtainer/trunk}"
  export LABTAINER_DNS="${LABTAINER_DNS:-10.0.11.20}"
  cd "$LT"
  docker network rm lab_net >/dev/null 2>&1 || true
  ./bin/labtainer -q -r "$LAB"
fi

echo "[1/5] Waiting for Portal..."
wait_portal

echo "[2/5] Copying latest app and resetting Portal DB/log..."
docker cp "$SRC/lab/victim-portal/webapp/app.py" "$PORTAL:/home/ubuntu/webapp/app.py"
docker exec "$PORTAL" rm -f /home/ubuntu/webapp/datn.db
docker exec "$PORTAL" systemctl restart datn-portal
wait_portal
docker exec "$PORTAL" rm -f /var/log/datn/app.jsonl

echo "[3/5] Resetting victim baseline..."
docker exec "$VICTIM" rm -f /home/ubuntu/victim.jwt /home/ubuntu/victim.jar
docker exec "$VICTIM" systemctl restart datn-baseline
wait_baseline
sleep 2

echo "[4/5] Copying detector/responder and clearing incident state..."
docker exec "$MONITOR" mkdir -p /home/ubuntu/responder /home/ubuntu/incident
docker cp "$SRC/lab/monitor/detector/detect.py" "$MONITOR:/home/ubuntu/detector/detect.py"
docker cp "$SRC/lab/monitor/responder/responder.py" "$MONITOR:/home/ubuntu/responder/responder.py"
docker exec "$MONITOR" sh -c \
  'rm -f /home/ubuntu/incident/response_state.json /home/ubuntu/incident/response_report.json /home/ubuntu/incident/incident_summary.json /home/ubuntu/incident/alerts.log /home/ubuntu/incident/timeline.csv'

echo "[5/5] Verifying clean baseline..."
docker exec "$PORTAL" jq -r \
  'select(.event_type=="login_success" or .event_type=="token_issued")
   | "\(.event_type) src=\(.src_ip) jti=\(.jti)"' \
  /var/log/datn/app.jsonl | tail -2

echo
echo "READY. Start with B1:"
echo "docker exec $ATTACKER curl -s -o /dev/null -w 'backup: HTTP %{http_code}\\n' $BASE/backup/users.csv"
