#!/system/bin/sh

UPI=0
UPD=0
NUXI=0
NUXD=0
GUARD=0
ROOT=0
UEC=0
UPROT=0
UPXML=0

[ "$(id -u 2>/dev/null)" = "0" ] && ROOT=1

pm list packages 2>/dev/null | grep -qx 'package:com.oculus.updater' && UPI=1
pm list packages -d --user 0 2>/dev/null | grep -qx 'package:com.oculus.updater' && UPD=1
pm list packages 2>/dev/null | grep -qx 'package:com.oculus.nux.ota' && NUXI=1
pm list packages -d --user 0 2>/dev/null | grep -qx 'package:com.oculus.nux.ota' && NUXD=1
if [ -f /data/local/tmp/eureka_ota_protected ] && grep -qx 'com.oculus.updater' /data/local/tmp/eureka_ota_protected 2>/dev/null; then
  UPROT=1
fi
if grep -q 'name="com\.oculus\.updater".*enabled="[23]"' /data/system/users/0/package-restrictions.xml 2>/dev/null; then
  UPXML=1
elif [ -f /data/local/tmp/eureka_ota_pkg_restrict ] && [ "$UPD" = 0 ]; then
  UPXML=1
fi

URL=$(settings get global ota_update_server_url 2>/dev/null)
DL=$(settings get global ota_download_url 2>/dev/null)
OTAOFF=$(settings get global ota_disable_automatic_update 2>/dev/null)

PREF=/system_ext/bin/oculuspreferences
[ -x "$PREF" ] || PREF=$(command -v oculuspreferences 2>/dev/null)
DEFER=""
APP=""
SHUT=""
if [ -n "$PREF" ] && [ -x "$PREF" ]; then
  DEFER=$("$PREF" --getc auto_up_defer_time_ms 2>&1 | tr '\n' ' ')
  APP=$("$PREF" --getc app_auto_updates_enabled 2>&1 | tr '\n' ' ')
  SHUT=$("$PREF" --getc update_before_shutdown_enabled 2>&1 | tr '\n' ' ')
fi

if [ -f /data/local/tmp/eureka_ota_guard.pid ]; then
  gp=$(cat /data/local/tmp/eureka_ota_guard.pid 2>/dev/null)
  case "$gp" in
    ''|*[!0-9]*) ;;
    *)
      if [ -d "/proc/$gp" ]; then
        if [ -r "/proc/$gp/cmdline" ]; then
          if tr '\0' ' ' < "/proc/$gp/cmdline" 2>/dev/null | grep -q 'eureka_ota_guard.sh'; then
            GUARD=1
          fi
        else
          GUARD=1
        fi
      fi
      ;;
  esac
fi

UEC_BIN=/system/bin/update_engine_client
[ -x "$UEC_BIN" ] || UEC_BIN=$(command -v update_engine_client 2>/dev/null)
[ -n "$UEC_BIN" ] && [ -x "$UEC_BIN" ] && UEC=1

echo "UPI=$UPI"
echo "UPD=$UPD"
echo "UPROT=$UPROT"
echo "UPXML=$UPXML"
echo "NUXI=$NUXI"
echo "NUXD=$NUXD"
echo "GUARD=$GUARD"
echo "ROOT=$ROOT"
echo "UEC=$UEC"
echo "URL=$URL"
echo "DL=$DL"
echo "OTAOFF=$OTAOFF"
echo "DEFER=$DEFER"
echo "APP=$APP"
echo "SHUT=$SHUT"
echo "__HX_OTA_STATUS__=1"
