#!/system/bin/sh

PIDFILE=/data/local/tmp/eureka_frida.pid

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

stop_frida_processes 15
sleep 1
stop_frida_processes 9
rm -f "$PIDFILE"
echo "__HX_FRIDA_STOP__=ok"
