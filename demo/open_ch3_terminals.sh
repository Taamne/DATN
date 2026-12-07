#!/usr/bin/env bash
set -euo pipefail

LAB=web-attk-identity-session-hijacking
ATTACKER=$LAB.attacker.student
PORTAL=$LAB.victim-portal.student
VICTIM=$LAB.victim.student
MONITOR=$LAB.monitor.student
SESSION=datn
ENV_FILE="$HOME/DATN/.env.telegram"

if [ -f "$ENV_FILE" ]; then
  set -a
  . "$ENV_FILE"
  set +a
fi

for c in "$ATTACKER" "$PORTAL" "$VICTIM" "$MONITOR"; do
  if ! docker ps --format '{{.Names}}' | grep -qx "$c"; then
    echo "ERROR: container $c is not running. Start the lab first." >&2
    exit 1
  fi
  # Skip Labtainer's "cat instructions | less" startup pager.
  docker exec -u ubuntu "$c" mkdir -p /tmp/.mylockdir >/dev/null 2>&1 || true
done

if ! command -v tmux >/dev/null 2>&1; then
  echo "tmux not found. Run these 4 commands in 4 terminals:"
  echo "docker exec -it $ATTACKER bash"
  echo "docker exec -it $PORTAL bash"
  echo "docker exec -it $VICTIM bash"
  echo "docker exec -it $MONITOR bash"
  exit 0
fi

tmux kill-session -t "$SESSION" >/dev/null 2>&1 || true

MONITOR_ENV=""
if [ -n "${TELEGRAM_BOT_TOKEN:-}" ] && [ -n "${TELEGRAM_CHAT_ID:-}" ]; then
  MONITOR_ENV="-e TELEGRAM_BOT_TOKEN -e TELEGRAM_CHAT_ID"
fi

tmux new-session -d -s "$SESSION" -n demo \
  "docker exec -it -u ubuntu $ATTACKER bash -lc 'cd /home/ubuntu && exec bash'"
tmux set-option -t "$SESSION" pane-base-index 0
tmux split-window -h -t "$SESSION:demo" \
  "docker exec -it -u ubuntu $PORTAL bash -lc 'cd /home/ubuntu/webapp && exec bash'"
tmux split-window -v -t "$SESSION:demo.0" \
  "docker exec -it -u ubuntu $VICTIM bash -lc 'cd /home/ubuntu && exec bash'"
tmux split-window -v -t "$SESSION:demo.1" \
  "bash /home/thanhtam/DATN/monitor_host.sh"

tmux select-layout -t "$SESSION:demo" tiled
# Put PORTAL top-right and VICTIM bottom-left, MONITOR bottom-right.
tmux swap-pane -s "$SESSION:demo.1" -t "$SESSION:demo.3"
tmux swap-pane -s "$SESSION:demo.2" -t "$SESSION:demo.3"
tmux set-option -t "$SESSION:demo" pane-border-status top
tmux set-option -t "$SESSION:demo" pane-border-format ' #{pane_title} '
tmux select-pane -t "$SESSION:demo.0" -T 'ATTACKER .3'
tmux select-pane -t "$SESSION:demo.1" -T 'PORTAL .2'
tmux select-pane -t "$SESSION:demo.2" -T 'VICTIM .4'
tmux select-pane -t "$SESSION:demo.3" -T 'MONITOR .5 (host)'
tmux select-pane -t "$SESSION:demo.0"

echo "Tmux 4-pane session created: ATTACKER | PORTAL | VICTIM | MONITOR(host)"
echo "Switch pane: Ctrl-b arrow / Ctrl-b o"
echo "Zoom pane:   Ctrl-b z   (press again to unzoom)"
echo "Detach:      Ctrl-b d"

if [ "${1:-}" = "--detach" ]; then
  exit 0
fi
if [ -n "${TMUX:-}" ]; then
  tmux switch-client -t "$SESSION:demo"
else
  tmux attach -t "$SESSION"
fi
