#!/usr/bin/env bash
set -euo pipefail
ENV_FILE="$HOME/DATN/.env.telegram"
if [ ! -f "$ENV_FILE" ]; then
  echo "ERROR: $ENV_FILE not found" >&2
  exit 1
fi
set -a
. "$ENV_FILE"
set +a
if [ -z "${TELEGRAM_BOT_TOKEN:-}" ]; then
  echo "ERROR: TELEGRAM_BOT_TOKEN is empty in $ENV_FILE" >&2
  exit 1
fi

CHAT_ID=""
for i in $(seq 1 30); do
  CHAT_ID=$(TELEGRAM_BOT_TOKEN="$TELEGRAM_BOT_TOKEN" python3 - <<'PY'
import json, os, urllib.request
token=os.environ['TELEGRAM_BOT_TOKEN']
url='https://api.telegram.org/bot%s/getUpdates' % token
try:
    with urllib.request.urlopen(url, timeout=15) as r:
        data=json.loads(r.read().decode())
except Exception:
    raise SystemExit(0)
for u in reversed(data.get('result', [])):
    m=u.get('message') or u.get('edited_message') or u.get('channel_post') or {}
    chat=m.get('chat') or {}
    if chat.get('id') is not None:
        print(chat['id'])
        break
PY
)
  if [ -n "$CHAT_ID" ]; then
    break
  fi
  echo "Đang chờ tin nhắn Telegram... ($i/30). Mở @Tamdttbot và gửi 'hello'."
  sleep 2
done

if [ -z "$CHAT_ID" ]; then
  echo "Chưa thấy chat_id sau 60 giây. Mở Telegram @Tamdttbot, bấm Start hoặc gửi 'hello', rồi chạy lại:"
  echo "  ~/DATN/setup_telegram.sh"
  exit 1
fi

printf "TELEGRAM_BOT_TOKEN='%s'\nTELEGRAM_CHAT_ID='%s'\n" "$TELEGRAM_BOT_TOKEN" "$CHAT_ID" > "$ENV_FILE"
chmod 600 "$ENV_FILE"
echo "Đã lưu TELEGRAM_BOT_TOKEN và TELEGRAM_CHAT_ID vào $ENV_FILE"
