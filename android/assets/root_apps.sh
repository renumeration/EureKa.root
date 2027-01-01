#!/system/bin/sh
# List or set Magisk superuser policies without using Magisk's VR prompt.
# Every write is read back; exit status from `magisk --sqlite` is not reliable.

OP=${1:-list}
UID_ARG=${2:-}
POLICY_ARG=${3:-}

MAGISK=""
for m in /debug_ramdisk/magisk64 /debug_ramdisk/magisk /system/bin/magisk /data/adb/magisk/magisk64; do
  if [ -x "$m" ]; then
    MAGISK="$m"
    break
  fi
done

fail() {
  echo "__HX_ROOT_APPS__=error"
  echo "REASON=$1"
  exit 1
}

[ "$(id -u 2>/dev/null)" = "0" ] || fail no_root
[ -n "$MAGISK" ] || fail magisk_missing
if ! pgrep -x magiskd >/dev/null 2>&1 && ! pidof magiskd >/dev/null 2>&1; then
  fail magiskd_down
fi

case "$OP" in
  list)
    _out=$(timeout -k 2 12 "$MAGISK" --sqlite "SELECT uid,policy FROM policies" 2>/dev/null)
    _rc=$?
    [ "$_rc" -eq 0 ] || fail magiskd_error
    [ -n "$_out" ] && printf '%s\n' "$_out"
    echo "__HX_ROOT_APPS__=list_ok"
    ;;
  set)
    case "$UID_ARG" in
      ''|*[!0-9]*) fail bad_uid ;;
    esac
    case "$POLICY_ARG" in
      1|2) ;;
      *) fail bad_policy ;;
    esac
    timeout -k 2 12 "$MAGISK" --sqlite \
      "INSERT OR REPLACE INTO policies(uid,policy,until,logging,notification) VALUES($UID_ARG,$POLICY_ARG,0,1,0)" \
      >/dev/null 2>&1
    _seen=$(timeout -k 2 12 "$MAGISK" --sqlite \
      "SELECT policy FROM policies WHERE uid=$UID_ARG" 2>/dev/null |
      sed -n 's/^policy=//p' | head -n 1)
    if [ "$_seen" != "$POLICY_ARG" ]; then
      fail policy_not_persisted
    fi
    echo "SAVED_UID=$UID_ARG"
    echo "SAVED_POLICY=$POLICY_ARG"
    echo "__HX_ROOT_APPS__=set_ok"
    ;;
  *)
    fail bad_operation
    ;;
esac
exit 0
