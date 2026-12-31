#!/system/bin/sh
# Reports EureKA.root's runtime Magisk Zygisk state. Run as root when available.

ROOT=0
[ "$(id -u 2>/dev/null)" = "0" ] && ROOT=1

MAGISK=""
for m in /debug_ramdisk/magisk64 /debug_ramdisk/magisk /data/adb/magisk/magisk64 /data/adb/magisk/magisk /system/bin/magisk; do
  if [ -x "$m" ]; then
    MAGISK="$m"
    break
  fi
done

MAGISKD=0
pidof magiskd >/dev/null 2>&1 && MAGISKD=1

ZYG_DB=0
if [ -n "$MAGISK" ] && [ "$MAGISKD" = 1 ]; then
  ZYG_DB=$(timeout -k 2 8 "$MAGISK" --sqlite "SELECT value FROM settings WHERE key='zygisk'" 2>/dev/null | sed -n 's/^value=//p' | head -n 1)
  [ -n "$ZYG_DB" ] || ZYG_DB=0
fi

BRIDGE=$(getprop ro.dalvik.vm.native.bridge 2>/dev/null)
LOADER=0
if [ -e /system/lib64/libzygisk.so ] || [ -e /system/lib/libzygisk.so ]; then
  LOADER=1
fi

ACTIVE=0
for z in zygote64 zygote app_zygote; do
  for p in $(pidof "$z" 2>/dev/null); do
    if grep -q 'libzygisk\.so' "/proc/$p/maps" 2>/dev/null; then
      ACTIVE=1
    fi
  done
done

MODULES=0
if [ "$ROOT" = 1 ]; then
  MODULES=$(ls -d /data/adb/modules/*/zygisk 2>/dev/null | wc -l | tr -d ' ')
  [ -n "$MODULES" ] || MODULES=0
fi

STATE=disabled
if [ "$ROOT" != 1 ]; then
  STATE=no_root
elif [ -z "$MAGISK" ] || [ "$MAGISKD" != 1 ]; then
  STATE=unavailable
elif [ "$ACTIVE" = 1 ]; then
  STATE=active
elif [ "$ZYG_DB" = 1 ] && [ "$LOADER" = 1 ]; then
  case "$BRIDGE" in
    libzygisk.so*) STATE=armed ;;
    *) STATE=pending ;;
  esac
elif [ "$ZYG_DB" = 1 ]; then
  STATE=pending
fi

echo "ROOT=$ROOT"
echo "MAGISK=$MAGISK"
echo "MAGISKD=$MAGISKD"
echo "DB=$ZYG_DB"
echo "BRIDGE=$BRIDGE"
echo "LOADER=$LOADER"
echo "ACTIVE=$ACTIVE"
echo "MODULES=$MODULES"
echo "STATE=$STATE"
echo "__HX_ZYG_STATUS__=1"
