T=/data/local/tmp
echo __HX_STAGE__=1
SWEEP_BB=""
TMP_BB="$T/.hx_unroot_bb_bin"
TMP_BB_BIN="$TMP_BB/busybox"
LAST_BB_PROBLEM="no-busybox"
for cand in "$T/busybox" /data/adb/magisk/busybox /system/bin/busybox; do
  [ -x "$cand" ] || continue
  # Any copy outside /data/local/tmp can disappear during cleanup (the
  # /data/adb tree is removed and our own /system/bin mirror is detached),
  # so require a private copy in /data/local/tmp before using it. BusyBox
  # chooses its applet from argv[0]'s basename, so the copy must be named
  # "busybox"; a copy named anything else fails with "applet not found".
  "$cand" mkdir -p "$TMP_BB" 2>/dev/null
  "$cand" cp -f "$cand" "$TMP_BB_BIN" 2>/dev/null
  "$cand" chmod 755 "$TMP_BB_BIN" 2>/dev/null
  if [ ! -x "$TMP_BB_BIN" ] || ! "$TMP_BB_BIN" true 2>/dev/null; then
    LAST_BB_PROBLEM="unusable"
    continue
  fi
  APPLETS=$("$TMP_BB_BIN" --list 2>/dev/null)
  MISSING=""
  for a in sh awk readlink umount nsenter grep pgrep pidof stat chown chmod rm tr sleep cp mkdir head mount true kill; do
    case "
$APPLETS
" in
      *"
$a
"*) : ;;
      *) MISSING="${MISSING:+$MISSING,}$a" ;;
    esac
  done
  if [ -z "$MISSING" ]; then
    SWEEP_BB="$TMP_BB_BIN"
    break
  fi
  LAST_BB_PROBLEM="missing:$MISSING"
done
if [ -z "$SWEEP_BB" ]; then
  rm -rf "$TMP_BB" 2>/dev/null
  echo "__HX_STAGE_FAIL__=1 busybox-$LAST_BB_PROBLEM"
  exit 0
fi
trap 'if [ -n "$SWEEP_BB" ]; then "$SWEEP_BB" rm -rf "$TMP_BB" 2>/dev/null; fi' EXIT HUP INT TERM
echo "__HX_INFO__=busybox=$SWEEP_BB"
collect_pids() {
  if [ "$1" = "guard" ]; then
    "$SWEEP_BB" pgrep -f 'guard\.sh|rootbeer_daemon_guard' 2>/dev/null
  else
    "$SWEEP_BB" pgrep -f 'rb_daemon|rb_su|magiskd|magisk64.*daemon|magisk32.*daemon|com\.horizonx\.magisk|com\.singularity\.magisk|su.*mount-master' 2>/dev/null
  fi
}
filter_alive() {
  O=""
  for x in $1; do
    if [ -r "/proc/$x/status" ] && ! "$SWEEP_BB" grep -q '^State:.*Z' "/proc/$x/status" 2>/dev/null; then O="$O $x"; fi
  done
  echo "$O"
}
round=0
G=""
while [ $round -lt 5 ]; do
  G=$(collect_pids guard)
  G="$G $("$SWEEP_BB" pidof guard.sh 2>/dev/null) $("$SWEEP_BB" pidof rootbeer_daemon_guard.sh 2>/dev/null)"
  G=$(filter_alive "$G")
  [ -z "$G" ] && break
  kill -9 $G 2>/dev/null
  "$SWEEP_BB" sleep 1
  round=$((round+1))
done
if [ -n "$G" ]; then echo "__HX_STAGE_FAIL__=1 guard-still-running:$G"; exit 0; fi
echo "__HX_INFO__=root guard stopped"
round=0
D=""
while [ $round -lt 5 ]; do
  D=$(collect_pids daemons)
  D="$D $("$SWEEP_BB" pidof rb_daemon rb_su magiskd 2>/dev/null)"
  D=$(filter_alive "$D")
  [ -z "$D" ] && break
  kill -9 $D 2>/dev/null
  "$SWEEP_BB" sleep 1
  round=$((round+1))
done
if [ -n "$D" ]; then echo "__HX_STAGE_FAIL__=1 daemons-still-running:$D"; exit 0; fi
echo "__HX_INFO__=root daemons stopped"
echo __HX_STAGE_DONE__=1

echo __HX_STAGE__=2
"$SWEEP_BB" mount --make-rprivate / 2>/dev/null
sweep_scan() {
  reps=""; seen="|"
  for p in /proc/[0-9]*; do
    [ -r "$p/mountinfo" ] || continue
    ns=$("$SWEEP_BB" readlink "$p/ns/mnt" 2>/dev/null)
    [ -n "$ns" ] || ns="pid:$p"
    case "$seen" in *"|$ns|"*) continue;; esac
    seen="$seen$ns|"
    reps="$reps $p/mountinfo"
  done
  [ -n "$reps" ] || return 0
  # BusyBox awk aborts the whole run with no output when one input file has
  # vanished, which silently hid remaining mounts. Read each file through
  # getline instead so a transient pid can never truncate the scan.
  "$SWEEP_BB" awk -v reps="$reps" '
    function flush(pid,   n,i,a,prefix,keep,arr) {
      if (pid=="") return;
      n=0;
      for (a in hits) { arr[++n]=a }
      for (i=1;i<=n;i++) {
        a=arr[i]; keep=1; prefix=a;
        while (sub(/\/([^\/]+)$/, "", prefix)) {
          if (prefix=="") break;
          if (prefix in hits) { keep=0; break }
          if (prefix=="/") break
        }
        if (keep) print pid ":" a;
      }
      delete hits;
    }
    BEGIN {
      nr = split(reps, files, " ");
      for (ri = 1; ri <= nr; ri++) {
        f = files[ri];
        pid = f;
        sub(/^\/proc\//, "", pid);
        sub(/\/mountinfo$/, "", pid);
        if (pid !~ /^[0-9]+$/) continue;
        delete hits;
        while ((getline line < f) > 0) {
          nf = split(line, fld, " "); if (nf < 7) continue;
          mp = fld[5]; sep = 0;
          for (i = 6; i <= nf; i++) if (fld[i] == "-") { sep = i; break }
          if (!sep) continue;
          fst = fld[sep+1]; src = fld[sep+2]; root = fld[4]; ok = 0;
          if (mp=="/data/adb" || index(mp,"/data/adb/")==1) ok=1;
          else if (mp=="/data/local/tmp/suclone" || index(mp,"/data/local/tmp/suclone/")==1) ok=1;
          else if (mp=="/data/local/tmp/su" || mp=="/data/local/tmp/au") ok=1;
          else if (mp=="/debug_ramdisk") { if (fst=="tmpfs" && src=="magisk") ok=1 }
          else if (index(mp,"/debug_ramdisk/")==1) ok=1;
          else if (mp=="/system_ext/bin" || index(mp,"/system_ext/bin/")==1) ok=1;
          else if (mp=="/system/bin" || index(mp,"/system/bin/")==1) ok=1;
          else if (mp=="/system/etc/hosts") { if (root ~ /data\/|singularity|horizonx/ || src ~ /data\/|singularity|horizonx/ || fst=="tmpfs") ok=1 }
          if (ok) hits[mp]=1;
        }
        close(f);
        flush(pid);
      }
    }
  ' 2>/dev/null
}
count_items() {
  C=0
  for x in $1; do C=$((C+1)); done
  echo "$C"
}
diag_count=0
diag_limit=10
unmounted_ok=0
self_ns=$("$SWEEP_BB" readlink /proc/self/ns/mnt 2>/dev/null)
flush_ns() {
  [ -n "$1" ] || return 0
  [ -n "$2" ] || return 0
  tns=$("$SWEEP_BB" readlink "/proc/$1/ns/mnt" 2>/dev/null)
  if [ -n "$self_ns" ] && [ "$tns" = "$self_ns" ]; then
    so=$("$SWEEP_BB" sh -c '
      bb=$1; shift
      ok=0; bad=0
      for p in "$@"; do
        tries=0; fails=0; lasterr=""
        while [ "$tries" -lt 16 ]; do
          if ! "$bb" awk -v p="$p" "\$5==p {f=1} END {exit !f}" /proc/self/mountinfo 2>/dev/null; then
            break
          fi
          tries=$((tries+1))
          if err=$("$bb" umount -l "$p" 2>&1); then
            fails=0
          else
            lasterr=$err
            # A shared unmount can detach the mountpoint in peer namespaces
            # first, so EINVAL is only real if mountinfo still lists it here.
            if ! "$bb" awk -v p="$p" "\$5==p {f=1} END {exit !f}" /proc/self/mountinfo 2>/dev/null; then
              break
            fi
            fails=$((fails+1))
            [ "$fails" -ge 3 ] && break
          fi
        done
        if "$bb" awk -v p="$p" "\$5==p {f=1} END {exit !f}" /proc/self/mountinfo 2>/dev/null; then
          bad=$((bad+1))
          [ -n "$lasterr" ] || lasterr="still mounted after $tries attempt(s)"
          echo "umount $p: $lasterr"
        else
          ok=$((ok+1))
        fi
      done
      [ "$bad" -eq 0 ] && exit 0
      [ "$ok" -gt 0 ] && exit 10
      exit 11
    ' sweepbb "$SWEEP_BB" $2 2>&1)
  else
    so=$("$SWEEP_BB" nsenter -t "$1" -m -- "$SWEEP_BB" sh -c '
      bb=$1; shift
      ok=0; bad=0
      for p in "$@"; do
        tries=0; fails=0; lasterr=""
        while [ "$tries" -lt 16 ]; do
          if ! "$bb" awk -v p="$p" "\$5==p {f=1} END {exit !f}" /proc/self/mountinfo 2>/dev/null; then
            break
          fi
          tries=$((tries+1))
          if err=$("$bb" umount -l "$p" 2>&1); then
            fails=0
          else
            lasterr=$err
            if ! "$bb" awk -v p="$p" "\$5==p {f=1} END {exit !f}" /proc/self/mountinfo 2>/dev/null; then
              break
            fi
            fails=$((fails+1))
            [ "$fails" -ge 3 ] && break
          fi
        done
        if "$bb" awk -v p="$p" "\$5==p {f=1} END {exit !f}" /proc/self/mountinfo 2>/dev/null; then
          bad=$((bad+1))
          [ -n "$lasterr" ] || lasterr="still mounted after $tries attempt(s)"
          echo "umount $p: $lasterr"
        else
          ok=$((ok+1))
        fi
      done
      [ "$bad" -eq 0 ] && exit 0
      [ "$ok" -gt 0 ] && exit 10
      exit 11
    ' sweepbb "$SWEEP_BB" $2 2>&1)
  fi
  rc=$?
  if [ "$rc" -eq 0 ] || [ "$rc" -eq 10 ]; then unmounted_ok=$((unmounted_ok+1)); fi
  if [ -n "$so" ] || { [ "$rc" -ne 0 ] && [ "$rc" -ne 10 ]; }; then
    if [ $diag_count -lt $diag_limit ]; then
      first=$(printf '%s\n' "$so" | "$SWEEP_BB" head -n 1 2>/dev/null)
      [ -n "$first" ] || first="(no error output)"
      echo "__HX_WARN__=unmount failed pid=$1 rc=$rc: $first"
    fi
    diag_count=$((diag_count+1))
  fi
}
sweep_unmount() {
  rp=""; cmds=""
  for item in $1; do
    pid=${item%%:*}; mp=${item#*:}
    if [ "$pid" != "$rp" ]; then
      flush_ns "$rp" "$cmds"
      rp=$pid; cmds=""
    fi
    cmds="$cmds $mp"
  done
  flush_ns "$rp" "$cmds"
}
items=$(sweep_scan)
scan_rc=$?
if [ "$scan_rc" -ne 0 ]; then echo "__HX_STAGE_FAIL__=2 mount-scan-failed-$scan_rc"; exit 0; fi
n=$(count_items "$items")
pass=0
stall=0
clean=0
while true; do
  if [ "$n" = "0" ]; then
    clean=$((clean+1))
    [ "$clean" -ge 2 ] && break
    "$SWEEP_BB" sleep 1
    items=$(sweep_scan)
    scan_rc=$?
    if [ "$scan_rc" -ne 0 ]; then echo "__HX_STAGE_FAIL__=2 mount-scan-failed-$scan_rc"; exit 0; fi
    n=$(count_items "$items")
    continue
  fi
  clean=0
  if [ "$pass" -ge 24 ] || [ "$stall" -ge 3 ]; then break; fi
  before_ok=$unmounted_ok
  sweep_unmount "$items"
  pass=$((pass+1))
  "$SWEEP_BB" sleep 1
  items=$(sweep_scan)
  scan_rc=$?
  if [ "$scan_rc" -ne 0 ]; then echo "__HX_STAGE_FAIL__=2 mount-scan-failed-$scan_rc"; exit 0; fi
  n=$(count_items "$items")
  if [ "$unmounted_ok" = "$before_ok" ]; then stall=$((stall+1)); else stall=0; fi
done
echo "__HX_INFO__=mount sweep remaining=$n passes=$pass confirmed=$clean"
if [ "$n" != "0" ]; then
  shown=0
  for it in $items; do
    if [ "$shown" -lt 50 ]; then echo "__HX_MOUNTLEFT__=$it"; fi
    shown=$((shown+1))
  done
  if [ "$shown" -gt 50 ]; then echo "__HX_INFO__=mount sweep remaining list truncated to 50 of $shown"; fi
  echo "__HX_STAGE_FAIL__=2 mounts-remain:$n"
  exit 0
fi
if [ "$clean" -lt 2 ]; then
  echo "__HX_STAGE_FAIL__=2 mount-clean-unconfirmed"
  exit 0
fi
echo __HX_STAGE_DONE__=2

echo __HX_STAGE__=3
for f in /data/adb /data/adb/sound_overlay /debug_ramdisk/.magisk /debug_ramdisk/magisk /debug_ramdisk/magisk32 /debug_ramdisk/magisk64 /debug_ramdisk/magiskpolicy /debug_ramdisk/resetprop /debug_ramdisk/supolicy /debug_ramdisk/rootbeer_session.log /debug_ramdisk/stub.apk /data/cache/magisk.log /data/cache/magisk.log.bak /metadata/watchdog/magisk; do
  had=0
  if [ -e "$f" ] || [ -L "$f" ]; then had=1; fi
  "$SWEEP_BB" rm -rf "$f" 2>/dev/null
  if [ "$had" = "1" ]; then
    if [ -e "$f" ] || [ -L "$f" ]; then
      echo "__HX_WARN__=could not remove $f"
      echo "__HX_REMAINS__=$f"
    else
      echo "__HX_DELETED__=$f"
    fi
  fi
done
for f in /data/cache/magisk.log*; do
  if [ -e "$f" ] || [ -L "$f" ]; then
    "$SWEEP_BB" rm -f "$f" 2>/dev/null
    if [ -e "$f" ] || [ -L "$f" ]; then
      echo "__HX_WARN__=could not remove $f"
      echo "__HX_REMAINS__=$f"
    else
      echo "__HX_DELETED__=$f"
    fi
  fi
done
for f in asuid fixdir guard.sh HorizonX-Magisk.apk singularity-Magisk.apk librootbeer_su.so rb_daemon rb_su rb rootbeer_daemon.log rootbeer_daemon.sock rootbeer_daemon.pid rootbeer_daemon_guard.sh rootbeer_guard.pid rootbeer_guard.log rootbeer_guard_policy.sql rootbeer_payload_result rootbeer_policy.sql rootbeer_result session.log session.sh singularity_magisk.sh su suclone submount .hx_magisk_stage .sl_magisk_extract .hx_hosts_stage .hx_unroot_bb sl_pm_out sl_mnt_err sl_preinit_out sl_pol_out sl_pfd_err sl_result sp_mnt_err ba_mnt_err stager.log stager.err out_cfg.spec out_inject.spec out_libas.spec out_inject_revert.spec run.log kugel.log kugel.log.prev kugel_q2 ks.log ks_q2.log vec_monitor.log vec_monitor.done eh_pm_out eh_mnt_err eh_preinit_out eh_pol_out eh_pfd_err wq7x_run wq7x_kprobe cranberry_payload.sh cranberry_exploit.log cranberry_kaslr.log magisk_boot.log magisk_copy.log uar_exp_er bingsu_hold_fast filterprobe2 bingsu_gate.sh bingsu_chain.sh bingsu_payload.sh bingsu_go bingsu_securebits chain.status bingsu_hold.log g_selinux.log g_selinux.status timer rootbeer_exploit.log rootbeer_warmup.log mochi mochi_magisk tiramisu .tiramisu .tcmd run-out.txt tiramisu-q2 mochi.log q2.log q2root.log frida-server fugu dfpoison e2e.dex .raspsu .rh magisk.apk singularity_usb_switches singularity_usb_pause payload_chain.sh payload_chain.log rdbg_cred.ko uv.ko flip.ko cfg_patched.bin out_cfg_pe.spec hide_mc2.pid hide_mc2.log empty_mc2.so meta-horizonos.glb StartupSoundOverlay.apk gamepad_toggle.sh gamepad-cache-patched.txt persistent_port.sh remove_modules.sh soft_reboot.sh disable_ota.sh bootanimation.sh; do
  if [ -e "$T/$f" ] || [ -L "$T/$f" ]; then
    "$SWEEP_BB" rm -rf "$T/$f" 2>/dev/null
    if [ -e "$T/$f" ] || [ -L "$T/$f" ]; then
      echo "__HX_WARN__=could not remove $T/$f"
      echo "__HX_REMAINS__=$T/$f"
    else
      echo "__HX_DELETED__=$T/$f"
    fi
  fi
done
for f in "$T"/su.rootbeer-*; do
  if [ -e "$f" ] || [ -L "$f" ]; then
    "$SWEEP_BB" rm -f "$f" 2>/dev/null
    if [ -e "$f" ] || [ -L "$f" ]; then
      echo "__HX_WARN__=could not remove $f"
      echo "__HX_REMAINS__=$f"
    else
      echo "__HX_DELETED__=$f"
    fi
  fi
done
for f in Cranberry-Quest-3-Root-Release.zip HorizonX-Magisk.apk singularity-Magisk.apk StartupSoundOverlay.apk meta-horizonos.glb magisk.apk frida-server; do
  for d in /sdcard/Download /storage/emulated/0/Download /data/media/0/Download; do
    p="$d/$f"
    if [ -e "$p" ] || [ -L "$p" ]; then
      "$SWEEP_BB" rm -f "$p" 2>/dev/null
      if [ -e "$p" ] || [ -L "$p" ]; then
        echo "__HX_WARN__=could not remove $p"
        echo "__HX_REMAINS__=$p"
      else
        echo "__HX_DELETED__=$p"
      fi
    fi
  done
done
for c in red green blue; do
  lf=/sys/class/leds/$c/brightness
  if [ -f "$lf" ]; then
    "$SWEEP_BB" chown 1000:1000 "$lf" 2>/dev/null
    "$SWEEP_BB" chmod 640 "$lf" 2>/dev/null
  fi
done
led_readback() {
  lf=/sys/class/leds/$1/brightness
  if [ -f "$lf" ]; then
    v=$("$SWEEP_BB" stat -c '%u:%g:%a' "$lf" 2>&1)
    echo "__HX_LED_ROOT_$2__=$v"
  else
    echo "__HX_LED_ROOT_$2__=missing"
  fi
}
led_readback red RED
led_readback green GREEN
led_readback blue BLUE
INSTALLED=$(pm list packages 2>/dev/null | "$SWEEP_BB" tr -d '\r')
case "$INSTALLED" in
  *package:*) : ;;
  *) echo "__HX_WARN__=pm list packages unavailable in root shell (context=$(id -Z 2>/dev/null | "$SWEEP_BB" tr -d '\r\n'))" ;;
esac
for p in com.horizonx.magisk com.singularity.magisk com.jamman.horizonx com.rootbeergroup.rootbeer tir.am.isu com.derootify.app com.sukisu.nova com.topjohnwu.magisk eu.chainfire.supersu com.noshufou.android.su com.koushikdutta.superuser com.kingouser.com me.weishu.kernelsu com.raspsu.app; do
  found=0
  for line in $INSTALLED; do
    if [ "$line" = "package:$p" ]; then found=1; break; fi
  done
  [ "$found" = "1" ] || continue
  am force-stop "$p" >/dev/null 2>&1
  out=$(pm uninstall "$p" 2>&1)
  case "$out" in
    *Success*) echo "__HX_DELETED__=app:$p" ;;
    *)
      out2=$(pm uninstall --user 0 "$p" 2>&1)
      case "$out2" in
        *Success*) echo "__HX_DELETED__=app-user0:$p" ;;
        *)
          o1=$(printf '%s' "$out" | "$SWEEP_BB" tr '\n' ' ')
          o2=$(printf '%s' "$out2" | "$SWEEP_BB" tr '\n' ' ')
          echo "__HX_WARN__=uninstall failed $p: $o1 / $o2"
          ;;
      esac
      ;;
  esac
done
echo __HX_STAGE_DONE__=3

echo __HX_STAGE__=4
setenforce 1 2>/dev/null
E=$(getenforce 2>/dev/null | "$SWEEP_BB" tr -d '\r')
echo "__HX_INFO__=selinux=$E"
if [ "$E" != "Enforcing" ]; then echo "__HX_STAGE_FAIL__=4 selinux-$E"; exit 0; fi
for f in /system/bin/su /system/bin/au /system/bin/.hx /system/bin/magisk /system/bin/magiskpolicy /system/bin/resetprop /system/bin/supolicy /system/xbin/su /system/xbin/au /sbin/su /sbin/au /su/bin/su /su/bin/au /vendor/bin/su /vendor/bin/au /product/bin/su /product/bin/au /system_ext/bin/su /system_ext/bin/au /data/adb/ksu/bin/su /data/adb/ksu/bin/au /data/local/tmp/su /data/local/tmp/au /debug_ramdisk/su /debug_ramdisk/au; do
  if [ -e "$f" ] || [ -L "$f" ]; then
    "$SWEEP_BB" rm -rf "$f" 2>/dev/null
    if [ -e "$f" ] || [ -L "$f" ]; then
      echo "__HX_WARN__=could not remove $f"
      echo "__HX_REMAINS__=$f"
    else
      echo "__HX_DELETED__=$f"
    fi
  fi
done
for n in su au; do
  p=$(command -v "$n" 2>/dev/null)
  case "$p" in
    /*)
      if [ -e "$p" ] || [ -L "$p" ]; then
        "$SWEEP_BB" rm -f "$p" 2>/dev/null
        if [ -e "$p" ] || [ -L "$p" ]; then
          echo "__HX_WARN__=could not remove $p"
          echo "__HX_REMAINS__=$p"
        else
          echo "__HX_DELETED__=$p"
        fi
      fi
      ;;
  esac
done
echo __HX_STAGE_DONE__=4
exit 0

