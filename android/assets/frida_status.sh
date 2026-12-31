#!/system/bin/sh

BIN=/data/local/tmp/frida-server
VERFILE=/data/local/tmp/eureka_frida.version
PIDFILE=/data/local/tmp/eureka_frida.pid
PORT=27042
PORT_HEX=69A2

pid_alive() {
  case "$1" in ''|*[!0-9]*) return 1 ;; esac
  kill -0 "$1" 2>/dev/null || return 1
  tr '\0' ' ' < "/proc/$1/cmdline" 2>/dev/null | grep -q 'frida-server' || return 1
  return 0
}

INSTALLED=0
[ -x "$BIN" ] && INSTALLED=1
VERSION=""
[ -f "$VERFILE" ] && VERSION=$(tr -d '\r\n' < "$VERFILE" 2>/dev/null)

RUNNING=0
PID=""
if [ -f "$PIDFILE" ]; then
  p=$(tr -d '\r\n' < "$PIDFILE" 2>/dev/null)
  if pid_alive "$p"; then
    RUNNING=1
    PID="$p"
  fi
fi
if [ "$RUNNING" = 0 ]; then
  for d in /proc/[0-9]*; do
    [ -r "$d/cmdline" ] || continue
    cmd=$(tr '\0' ' ' < "$d/cmdline" 2>/dev/null)
    case "$cmd" in
      *"/data/local/tmp/frida-server"*)
        p=${d#/proc/}
        if pid_alive "$p"; then
          RUNNING=1
          PID="$p"
          printf '%s\n' "$PID" > "$PIDFILE" 2>/dev/null
          break
        fi
        ;;
    esac
  done
fi

LISTEN=0
if grep -qiE ":${PORT_HEX}[[:space:]].*[[:space:]]0A[[:space:]]" /proc/net/tcp /proc/net/tcp6 2>/dev/null; then
  LISTEN=1
fi

echo "INSTALLED=$INSTALLED"
echo "VERSION=$VERSION"
echo "RUNNING=$RUNNING"
echo "PID=$PID"
echo "LISTEN=$LISTEN"
echo "PORT=$PORT"
echo "BIN=$BIN"
echo "__HX_FRIDA_STATUS__=1"
