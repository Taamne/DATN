#!/usr/bin/env bash
cd /home/thanhtam/DATN
MONITOR=web-attk-identity-session-hijacking.monitor.student
ENVARGS=()
if [ -n "${TELEGRAM_BOT_TOKEN:-}" ] && [ -n "${TELEGRAM_CHAT_ID:-}" ]; then
  ENVARGS=(-e TELEGRAM_BOT_TOKEN -e TELEGRAM_CHAT_ID)
fi
mon() {
  docker exec -u ubuntu "${ENVARGS[@]}" "$MONITOR" "$@"
}
export -f mon
echo "MONITOR host console."
echo "Chạy lệnh trong monitor bằng: mon <lệnh>"
echo "Ví dụ: mon python3 /home/ubuntu/detector/detect.py --notify"
export PS1='MONITOR-HOST$ '
exec bash --noprofile --norc -i
