#!/system/bin/sh

VERSION="__FRIDA_VERSION__"
XZ=/data/local/tmp/eureka_frida_server.xz
NEW=/data/local/tmp/frida-server.new
BIN=/data/local/tmp/frida-server
VERFILE=/data/local/tmp/eureka_frida.version
PIDFILE=/data/local/tmp/eureka_frida.pid
LOG=/data/local/tmp/eureka_frida.log
PORT=27042
PORT_HEX=69A2
BB=/data/adb/magisk/busybox
MB=/data/adb/magisk/magiskboot

die() {
  echo "__HX_FRIDA_ERROR__=$1"
  exit 1
}

listening() {
  grep -qiE ":${PORT_HEX}[[:space:]].*[[:space:]]0A[[:space:]]" /proc/net/tcp /proc/net/tcp6 2>/dev/null
}

valid_new() {
  [ -s "$NEW" ] || return 1
  size=$(wc -c < "$NEW" 2>/dev/null | tr -d ' ')
  case "$size" in ''|*[!0-9]*) return 1 ;; esac
  [ "$size" -ge 1000000 ] || return 1
  v=$("$NEW" --version 2>/dev/null | head -n 1 | tr -d '\r\n')
  [ -n "$v" ]
}

stop_frida_processes() {
  sig="$1"
  for d in /proc/[0-9]*; do
    [ -r "$d/cmdline" ] || continue
    cmd=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null)
    case "$cmd" in
      *"/data/local/tmp/frida-server"*)
        p=${d#/proc/}
        case "$p" in ''|*[!0-9]*) continue ;; esac
        if [ "$p" != "$$" ]; then
          kill "-$sig" "$p" 2>/dev/null || true
        fi
        ;;
    esac
  done
}

[ "$(id -u 2>/dev/null)" = "0" ] || die not_root

if [ -f "$XZ" ] && [ -s "$XZ" ]; then
  ok=0
  if [ -x "$BB" ]; then
    rm -f "$NEW"
    if "$BB" unxz -c "$XZ" > "$NEW" 2>/dev/null; then
      chmod 755 "$NEW" 2>/dev/null
      valid_new && ok=1
    fi
  fi
  if [ "$ok" != 1 ] && command -v unxz >/dev/null 2>&1; then
    rm -f "$NEW"
    if unxz -c "$XZ" > "$NEW" 2>/dev/null; then
      chmod 755 "$NEW" 2>/dev/null
      valid_new && ok=1
    fi
  fi
  if [ "$ok" != 1 ] && [ -x "$MB" ]; then
    rm -f "$NEW"
    if "$MB" decompress "$XZ" "$NEW" >/dev/null 2>&1; then
      chmod 755 "$NEW" 2>/dev/null
      valid_new && ok=1
    fi
  fi
  if [ "$ok" != 1 ]; then
    rm -f "$NEW"
    die decompress_failed
  fi
  stop_frida_processes 15
  sleep 1
  stop_frida_processes 9
  mv -f "$NEW" "$BIN" || die install_failed
  chmod 755 "$BIN" 2>/dev/null || die chmod_failed
  printf '%s\n' "$VERSION" > "$VERFILE" 2>/dev/null
  chmod 644 "$VERFILE" 2>/dev/null
else
  [ -x "$BIN" ] || die server_missing
  current=$(tr -d '\r\n' < "$VERFILE" 2>/dev/null)
  [ "$current" = "$VERSION" ] || die version_mismatch
  stop_frida_processes 15
  sleep 1
  stop_frida_processes 9
fi

rm -f "$PIDFILE"
: > "$LOG" 2>/dev/null
chmod 644 "$LOG" 2>/dev/null

if command -v setsid >/dev/null 2>&1; then
  setsid "$BIN" -l 127.0.0.1:${PORT} </dev/null >>"$LOG" 2>&1 &
else
  nohup "$BIN" -l 127.0.0.1:${PORT} </dev/null >>"$LOG" 2>&1 &
fi

pid=""
i=0
while [ "$i" -lt 8 ]; do
  sleep 1
  for d in /proc/[0-9]*; do
    [ -r "$d/cmdline" ] || continue
    cmd=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null)
    case "$cmd" in
      *"/data/local/tmp/frida-server"*)
        p=${d#/proc/}
        case "$p" in ''|*[!0-9]*) continue ;; esac
        if kill -0 "$p" 2>/dev/null; then pid="$p"; fi
        ;;
    esac
  done
  if [ -n "$pid" ] && listening; then
    break
  fi
  i=$((i + 1))
done

if [ -z "$pid" ] || ! listening; then
  stop_frida_processes 9
  rm -f "$PIDFILE"
  echo "__HX_FRIDA_START__=failed"
  echo "__HX_FRIDA_LOG_BEGIN__"
  tail -n 30 "$LOG" 2>/dev/null
  echo "__HX_FRIDA_LOG_END__"
  exit 1
fi

printf '%s\n' "$pid" > "$PIDFILE" 2>/dev/null
chmod 644 "$PIDFILE" 2>/dev/null
rm -f "$XZ"
echo "__HX_FRIDA_START__=ok"
echo "__HX_FRIDA_PID__=$pid"
echo "__HX_FRIDA_VERSION__=$VERSION"
echo "__HX_FRIDA_PORT__=$PORT"
exit 0
