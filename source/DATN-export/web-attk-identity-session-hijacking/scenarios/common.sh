#!/bin/bash
# Shared helpers for the DATN identity/session scenario harness.
# Intended to be sourced by scenarios/*.sh. Requires Labtainer + Docker.
set -u

LAB=web-attk-identity-session-hijacking
PORTAL=http://172.26.0.2:8000
ATTACKER=$LAB.attacker.student
PORTAL_C=$LAB.victim-portal.student
VICTIM=$LAB.victim.student
MONITOR=$LAB.monitor.student
ROOT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
RESULTS_DIR=$ROOT_DIR/results
LABTAINER_BIN=$(command -v labtainer 2>/dev/null || true)
LABTAINER_STUDENT=
if [ -n "$LABTAINER_BIN" ]; then
    LABTAINER_STUDENT=$(cd "$(dirname "$LABTAINER_BIN")/.." && pwd)
fi

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

run_labtainer() {
    (cd "$LABTAINER_STUDENT" && labtainer "$@")
}

run_stoplab() {
    (cd "$LABTAINER_STUDENT" && stoplab "$@")
}

check_tools() {
    command -v labtainer >/dev/null 2>&1 || { echo "labtainer not in PATH"; exit 1; }
    command -v stoplab >/dev/null 2>&1 || { echo "stoplab not in PATH"; exit 1; }
    command -v docker >/dev/null 2>&1 || { echo "docker not in PATH"; exit 1; }
    if [ -z "$LABTAINER_STUDENT" ] || [ ! -f "$LABTAINER_STUDENT/bin/start.py" ]; then
        echo "Cannot locate labtainer-student/bin/start.py"
        exit 1
    fi
}

wait_portal() {
    for _ in $(seq 1 60); do
        if docker exec "$PORTAL_C" curl -sf http://127.0.0.1:8000/health >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    echo "portal did not become ready"
    return 1
}

wait_baseline() {
    for _ in $(seq 1 60); do
        if docker exec "$VICTIM" test -s /home/ubuntu/victim.jwt >/dev/null 2>&1; then
            sleep 2
            return 0
        fi
        sleep 1
    done
    echo "victim baseline did not complete"
    return 1
}

reset_lab() {
    log "reset $LAB"
    run_stoplab "$LAB" >/dev/null 2>&1 || true
    if ! run_labtainer -q -r "$LAB" >/tmp/labtainer_$LAB.log 2>&1; then
        echo "labtainer failed; tail follows"
        tail -40 /tmp/labtainer_$LAB.log
        exit 1
    fi
    wait_portal || exit 1
    wait_baseline || exit 1
}

begin_result() {
    local code="$1"
    local dir="$RESULTS_DIR/$code"
    rm -rf "$dir"
    mkdir -p "$dir"
    printf '%s\n' "$dir"
}

run_detect() {
    local out="$1"
    if ! docker exec "$MONITOR" grep -q "MITRE_TECHNIQUES" \
        /home/ubuntu/detector/detect.py 2>/dev/null; then
        echo "ERROR: monitor image is stale (no MITRE_TECHNIQUES); rebuild monitor locally"
        exit 1
    fi
    log "detect -> $out"
    if ! docker exec "$MONITOR" bash -c \
        'cd /home/ubuntu && python3 detector/detect.py' >"$out/detect.out" 2>&1; then
        cat "$out/detect.out"
        return 1
    fi
    docker cp "$MONITOR:/home/ubuntu/incident/alerts.log" \
        "$out/alerts.log" >/dev/null 2>&1 || : >"$out/alerts.log"
    docker cp "$MONITOR:/home/ubuntu/incident/incident_summary.json" \
        "$out/incident_summary.json" >/dev/null 2>&1 || echo '{}' \
        >"$out/incident_summary.json"
    cat "$out/detect.out"
}

save_meta() {
    local out="$1" scenario="$2" label="$3" expectation="$4" expected_json="$5"
    python3 - "$out/meta.json" "$scenario" "$label" "$expectation" "$expected_json" <<'PY'
import json
import sys

path, scenario, label, expectation, expected_json = sys.argv[1:6]
meta = {
    "scenario": scenario,
    "label": label,
    "expectation": expectation,
    "expected": json.loads(expected_json),
}
with open(path, "w", encoding="utf-8") as fh:
    json.dump(meta, fh, indent=2, ensure_ascii=False)
PY
}

check_tools
