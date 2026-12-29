echo __HX_UPROBE__=1
echo "__HX_BOOT__=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"
echo "__HX_HOSTS_FIRST__=$(head -n 1 /system/etc/hosts 2>/dev/null)"
for f in /system/bin/su /system/bin/au /system/bin/.hx /system/bin/magisk /system/bin/magiskpolicy /system/bin/resetprop /system/bin/supolicy /system/xbin/su /system/xbin/au /sbin/su /sbin/au /su/bin/su /su/bin/au /vendor/bin/su /vendor/bin/au /product/bin/su /product/bin/au /system_ext/bin/su /system_ext/bin/au /data/adb/ksu/bin/su /data/adb/ksu/bin/au /data/local/tmp/su /data/local/tmp/au /debug_ramdisk/su /debug_ramdisk/au; do
  if [ -e "$f" ] || [ -L "$f" ]; then echo "__HX_LEFT__=$f"; fi
done
# Stock Android recreates an empty /data/adb (directory link count 2, mode
# 0700 root:root) on every boot. A plain shell cannot stat it under SELinux
# Enforcing, so denial is not evidence of root data. Only flag /data/adb when
# stat actually succeeds and subdirectories exist (Magisk always creates
# /data/adb/magisk and /data/adb/modules, so the link count is above 2). Under
# Enforcing the root stage's explicit __HX_REMAINS__ marker covers any
# /data/adb that its rm -rf could not remove.
ADB_LINKS=$(stat -c '%h' /data/adb 2>/dev/null)
case "$ADB_LINKS" in
  ''|*[!0-9]*) : ;;
  *) [ "$ADB_LINKS" -gt 2 ] && echo "__HX_LEFT__=/data/adb" ;;
esac
for f in /data/local/tmp/su.rootbeer-*; do
  if [ -e "$f" ] || [ -L "$f" ]; then echo "__HX_LEFT__=$f"; fi
done
for f in /data/cache/magisk.log*; do
  if [ -e "$f" ]; then echo "__HX_LEFT__=$f"; fi
done
PROC_PAT='guard\.sh|rootbeer_daemon_guard|rb_daemon|rb_su|magiskd|magisk64|magisk32|/debug_ramdisk/|/data/adb/|/data/local/tmp/suclone'
SEEN=" "
for pid in $(pgrep -f "$PROC_PAT" 2>/dev/null) $(pidof magiskd rb_daemon rb_su guard.sh 2>/dev/null); do
  case "$SEEN" in *" $pid "*) continue ;; esac
  SEEN="$SEEN$pid "
  [ "$pid" = "$$" ] && continue
  if grep -q '^State:.*Z' "/proc/$pid/status" 2>/dev/null; then continue; fi
  c=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)
  comm=$(cat "/proc/$pid/comm" 2>/dev/null)
  [ -n "$c" ] || c="$comm"
  case "$c $comm" in
    *guard.sh*|*rootbeer_daemon_guard*|*rb_daemon*|*rb_su*|*magiskd*|*magisk64*|*magisk32*|*/debug_ramdisk/*|*/data/adb/*|*/data/local/tmp/suclone*) echo "__HX_LEFTPROC__=$pid $c";;
  esac
done
PAT=' /system/bin(/| )| /system_ext/bin(/| )| /data/adb(/| )| /data/local/tmp/suclone(/| )| /data/local/tmp/su(/| )| /data/local/tmp/au(/| )| /system/etc/hosts | /debug_ramdisk [^ ]+ - tmpfs magisk | /debug_ramdisk/'
H=$(grep -l -E "$PAT" /proc/[0-9]*/mountinfo 2>/dev/null | wc -l | tr -d ' \r')
S=""
if [ "$H" != "0" ]; then
  S=$(grep -h -E "$PAT" /proc/[0-9]*/mountinfo 2>/dev/null | head -n 3 | tr '\n' '|')
fi
echo "__HX_MOUNTCOUNT__=$H"
echo "__HX_MOUNTSAMPLE__=$S"
LIST=$(pm list packages 2>/dev/null | tr -d '\r')
case "$LIST" in
  *package:*) echo __HX_PKG_LIST_OK__=1 ;;
  *) echo __HX_PKG_LIST_OK__=0 ;;
esac
PL=0
for p in com.horizonx.magisk com.singularity.magisk com.jamman.horizonx com.rootbeergroup.rootbeer tir.am.isu com.derootify.app com.sukisu.nova com.topjohnwu.magisk eu.chainfire.supersu com.noshufou.android.su com.koushikdutta.superuser com.kingouser.com me.weishu.kernelsu com.raspsu.app; do
  found=0
  oldIFS=$IFS
  IFS='
'
  for line in $LIST; do
    if [ "$line" = "package:$p" ]; then found=1; break; fi
  done
  IFS=$oldIFS
  if [ "$found" = "1" ]; then
    echo "__HX_PKG_LEFT_ITEM__=$p"
    PL=$((PL+1))
  fi
done
echo "__HX_PKG_LEFT__=$PL"
led_stat() {
  v=$(stat -c '%u:%g:%a' "/sys/class/leds/$1/brightness" 2>&1)
  case "$v" in
    *"Permission denied"*|*"not accessible"*) echo denied ;;
    *"No such file"*|*"not found"*) echo missing ;;
    *) echo "$v" ;;
  esac
}
echo "__HX_LED_RED__=$(led_stat red)"
echo "__HX_LED_GREEN__=$(led_stat green)"
echo "__HX_LED_BLUE__=$(led_stat blue)"
echo __HX_UPROBE_DONE__=1
