#!/system/bin/sh

LOG=/data/local/tmp/eureka_ota_guard.log
PIDFILE=/data/local/tmp/eureka_ota_guard.pid
UEC=/system/bin/update_engine_client
[ -x "$UEC" ] || UEC=$(command -v update_engine_client 2>/dev/null)

if [ -z "$UEC" ] || [ ! -x "$UEC" ]; then
  echo "update_engine_client not found" >> "$LOG"
  exit 1
fi

echo $$ > "$PIDFILE"
chmod 644 "$PIDFILE" 2>/dev/null
echo "$(date '+%Y-%m-%d %H:%M:%S') guard started (pid $$)" >> "$LOG"

while true; do
  "$UEC" --follow 2>&1 | while IFS= read -r line; do
    case "$line" in
      *UPDATE_AVAILABLE*|*DOWNLOADING*|*VERIFYING*|*FINALIZING*)
        echo "$(date '+%Y-%m-%d %H:%M:%S') cancel: $line" >> "$LOG"
        "$UEC" --cancel >/dev/null 2>&1
        ;;
      *UPDATED_NEED_REBOOT*)
        echo "$(date '+%Y-%m-%d %H:%M:%S') reset pending reboot: $line" >> "$LOG"
        "$UEC" --reset_status >/dev/null 2>&1
        ;;
    esac
  done
  sleep 3
done
