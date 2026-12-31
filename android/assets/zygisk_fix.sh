#!/system/bin/sh
# Enables Zygisk by re-initialising the runtime Magisk daemon with zygisk=1.
# The app stages eureka_zygisk_magisk.sh and restarts zygote after this succeeds.
# The payload script stops and restarts the root guard around the repair.

APK=/data/local/tmp/HorizonX-Magisk.apk
PAYLOAD=/data/local/tmp/eureka_zygisk_magisk.sh

if [ "$(id -u 2>/dev/null)" != "0" ]; then
  echo "__HX_ZYGISK_FIX__=no_root"
  exit 1
fi

if [ ! -f "$PAYLOAD" ]; then
  echo "__HX_ZYGISK_FIX__=payload_missing"
  exit 1
fi

if [ ! -f "$APK" ]; then
  echo "__HX_ZYGISK_FIX__=apk_missing"
  exit 1
fi

export SL_ZYGISK_FIX=1
export SL_RESTART_ZYGOTE=0
export IONSTACK_APK="$APK"
export IONSTACK_PAYLOAD_RESULT=/data/local/tmp/eureka_zygisk_result
: > "$IONSTACK_PAYLOAD_RESULT" 2>/dev/null
chmod 666 "$IONSTACK_PAYLOAD_RESULT" 2>/dev/null

sh "$PAYLOAD"
rc=$?

echo "__HX_ZYGISK_SCRIPT_RC=$rc"
grep -h '^sl_magisk=' "$IONSTACK_PAYLOAD_RESULT" 2>/dev/null | tail -n 1
grep -h '^sl_magisk_zygisk=' "$IONSTACK_PAYLOAD_RESULT" 2>/dev/null | tail -n 1

if [ "$rc" -eq 0 ]; then
  echo "__HX_ZYGISK_FIX__=ok"
else
  echo "__HX_ZYGISK_FIX__=fail"
fi
exit "$rc"
