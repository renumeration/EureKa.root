#!/system/bin/sh
# desc: HorizonX Magisk (v30.7) via tmpfs, no boot patch
# Payload: install + activate HorizonX Magisk (Magisk v30.7 with a
# Meta-Quest Zygisk fix) on an already-LPE'd, already-booted Quest, WITHOUT
# patching the boot image.

set -u

# Magisk's su prompt creates a FIFO and lchown()s it to the manager UID.
# Earlier capability-limited plants could not lchown() it, so this tiny LD_PRELOAD
# shim makes only "su_request_*" FIFOs world-readable/writable and passes every
# other call straight through. The current fake cred carries all
# capabilities; the shim stays as a harmless compatibility net.
SHIM=/data/local/tmp/librootbeer_su.so
if [ -f "$SHIM" ] && [ -r "$SHIM" ]; then
  export LD_PRELOAD="$SHIM"
else
  SHIM=""
fi

R=${IONSTACK_PAYLOAD_RESULT:-/dev/null}
# The host one-click pushes the APK to /data/local/tmp/HorizonX-Magisk.apk
# and exports IONSTACK_APK. The device has no curl, so if the APK was not
# staged there is nothing this script can do to fetch it.
APK=${IONSTACK_APK:-/data/local/tmp/HorizonX-Magisk.apk}
DATABIN=/data/adb/magisk
SECURE_DIR=/data/adb
MAGISKTMP=/debug_ramdisk
INTLROOT="$MAGISKTMP/.magisk"
BB="$DATABIN/busybox"
PKG=com.horizonx.magisk
ARCH_DIR=lib/arm64-v8a

# Latest versionName/Code for HorizonX Magisk
LATEST_VERSION_CODE=30700
LATEST_VERSION_NAME=1db2ceaf
WORK=/data/local/tmp/.sl_magisk_extract
STAGE_MARK=/data/local/tmp/.hx_magisk_stage

# live_setup.sh stops zygote around the setup so Zygisk is present from the
# moment every app process is forked. On a headset that restarts the whole VR
# shell for ~30s, so it is opt-in here rather than the default.
# DEVIATION: default 0. Set SL_RESTART_ZYGOTE=1 for the full live_setup.sh flow.
RESTART_ZYGOTE=${SL_RESTART_ZYGOTE:-0}
FIX_MODE=${SL_ZYGISK_FIX:-0}
if [ "$FIX_MODE" = 1 ]; then
  RESTART_ZYGOTE=0
fi

log()  { echo "[hx-magisk] $*"; }
res()  { echo "$*" >> "$R"; }
stage_begin() { date +%s > "$STAGE_MARK" 2>/dev/null; chmod 666 "$STAGE_MARK" 2>/dev/null; }
stage_end()   { rm -f "$STAGE_MARK" 2>/dev/null; }
die()  { stage_end; res "sl_magisk=fail stage=$1 reason=$2"; log "FAIL ($1): $2"; exit 1; }

# Zygisk is loaded by a zygote only when the native-bridge property is set at
# exec time. Report whether the *running* zygote already has it, whether the
# property is merely armed for the next one, or neither. The app uses "armed"
# to decide whether it must reload zygote once after this session. Quietly
# return a single token so the result file stays line-oriented.
zygisk_state() {
  zs_bridge=$(getprop ro.dalvik.vm.native.bridge 2>/dev/null)
  zs_armed=no
  case "$zs_bridge" in
    libzygisk.so*) zs_armed=yes ;;
  esac
  zs_active=no
  for zs_z in zygote64 zygote; do
    for zs_p in $(pidof "$zs_z" 2>/dev/null); do
      if grep -q 'libzygisk\.so' "/proc/$zs_p/maps" 2>/dev/null; then
        zs_active=yes
      fi
    done
  done
  if [ "$zs_active" = yes ]; then
    echo "active"
  elif [ "$zs_armed" = yes ]; then
    echo "armed"
  else
    echo "idle"
  fi
}

# magiskd forks asynchronously. A bare `pgrep` immediately after a boot stage
# races the daemon start and used to turn a healthy install into a failure.
wait_magiskd() {
  i=0
  while [ "$i" -lt 30 ]; do
    pgrep -x magiskd >/dev/null 2>&1 && return 0
    sleep 0.2 2>/dev/null || sleep 1
    i=$((i + 1))
  done
  return 1
}

# `magisk --sqlite` exits 0 even when SQLite rejects the statement; the daemon
# only logs the error. Never treat the CLI's exit status as proof that a write
# landed. Write a per-run sentinel, read it back, require an exact match, then
# clean it up. A read-only magisk.db handle (restorecon() chmods the file to
# 0000 while the daemon is starting) makes INSERT and DELETE silent no-ops
# while SELECT still works - that is the "grants do not stick" failure.
db_write_probe() {
  _dbp_bin=${1:-}
  [ -n "$_dbp_bin" ] && [ -x "$_dbp_bin" ] || return 1
  chmod 600 "$SECURE_DIR/magisk.db" 2>/dev/null
  _dbp_token="$(( $(date +%s) * 1000 + ($$ % 1000) ))"
  timeout -k 2 8 "$_dbp_bin" --sqlite \
    "INSERT OR REPLACE INTO settings(key,value) VALUES('eureka_db_probe','$_dbp_token')" \
    >/dev/null 2>&1
  _dbp_seen=$(timeout -k 2 8 "$_dbp_bin" --sqlite \
    "SELECT value FROM settings WHERE key='eureka_db_probe'" 2>/dev/null |
    sed -n 's/^value=//p' | head -n 1)
  timeout -k 2 8 "$_dbp_bin" --sqlite \
    "DELETE FROM settings WHERE key='eureka_db_probe'" >/dev/null 2>&1
  [ -n "$_dbp_seen" ] && [ "$_dbp_seen" = "$_dbp_token" ]
}

# The exploit execs this payload in u:r:kernel:s0. servicemanager cached
# enforcing=1 at boot and was never notified when the exploit flipped the
# kernel flag by a memory write, so it still refuses package-service lookups
# from kernel domain (avc: denied { find } ... permissive=0) even though
# getenforce reports Permissive. Magisk's su re-enters in u:r:magisk:s0, where
# the package service is allowed. Route pm/dumpsys through Magisk's su once
# magiskd is reachable; fall back to direct execution otherwise. All callers
# below pass only fixed, space-free arguments (flags, package name, APK path).
DOMAIN_SU="$MAGISKTMP/su"
DOMAIN_SU_OK=no
domain_su_ok() {
  [ "$DOMAIN_SU_OK" = yes ] && return 0
  [ -x "$DOMAIN_SU" ] || return 1
  if timeout -k 2 8 "$DOMAIN_SU" -c 'id -u' 2>/dev/null | grep -qx 0; then
    DOMAIN_SU_OK=yes
    return 0
  fi
  return 1
}
pm_run() {
  if domain_su_ok; then
    timeout -k 2 120 "$DOMAIN_SU" -c "pm $*"
  else
    pm "$@"
  fi
}
dumpsys_run() {
  if domain_su_ok; then
    timeout -k 2 60 "$DOMAIN_SU" -c "dumpsys $*"
  else
    dumpsys "$@"
  fi
}

# Manager install helpers. The manager app is installed once magiskd is up and
# before the post-fs-data/boot-complete stages: post_fs_data() ->
# preserve_stub_apk() and boot_complete() -> ensure_manager() both look for the
# manager. Magisk's pm_install boot-complete fallback only installs the 82 KB
# stub.apk, so the full manager must be installed explicitly. It cannot run at
# extraction time because the exploit's shell is in u:r:kernel:s0, where
# package-service lookups are refused (see pm_run above).
#
# List every installed Magisk manager package (official app, forks, old
# Singularity builds and the HorizonX package itself). The device safety
# package is explicitly excluded and is never uninstalled.
manager_packages() {
  pm_run list packages 2>/dev/null | tr -d '\r' | sed -n 's/^package://p' | while IFS= read -r p; do
    case "$p" in
      ''|com.jamman.devicesafety) continue ;;
      *[!A-Za-z0-9._]*) continue ;;
    esac
    case "$p" in
      *[Mm][Aa][Gg][Ii][Ss][Kk]*) echo "$p" ;;
    esac
  done
}

manager_uid() {
  pm_run list packages -U "$1" 2>/dev/null |
    sed -n 's/.*uid:\([0-9]*\).*/\1/p' | head -n 1
}

installed_manager_hash() {
  mp=$(pm_run path "$PKG" 2>/dev/null | tr -d '\r' |
    sed -n 's/^package://p' | head -n 1)
  [ -n "$mp" ] || return 1
  mh=$(sha256sum "$mp" 2>/dev/null | awk '{print $1}')
  [ -n "$mh" ] || return 1
  echo "$mh"
}

uninstall_manager() {
  pm_run uninstall "$1" >/data/local/tmp/sl_pm_out 2>&1 && return 0
  # Some builds only allow removing the package for the primary user.
  pm_run uninstall --user 0 "$1" >>/data/local/tmp/sl_pm_out 2>&1 && return 0
  return 1
}

install_manager() {
  pm_run install -r -g "$APK" >/data/local/tmp/sl_pm_out 2>&1 && return 0
  return 1
}

# Force-uninstall every installed Magisk manager, then always install the APK
# packaged in this release. Removing the old manager first guarantees the
# packaged app (and its bundled stub, which shares its signing key) is the one
# installed, regardless of any previous manager version or signature. Verify
# the installed base.apk hash afterwards: a concurrent su request can briefly
# make magiskd install its tiny stub, and that stub must never be left behind.
ensure_manager() {
  removed=0
  removed_uids=""
  for p in $(manager_packages); do
    u=$(manager_uid "$p")
    case "$u" in ''|*[!0-9]*) u= ;; esac
    log "uninstalling existing Magisk manager: $p"
    if uninstall_manager "$p"; then
      removed=$((removed + 1))
      [ -n "$u" ] && removed_uids="$removed_uids $u"
    else
      log "WARNING: pm uninstall $p failed: $(tail -c 200 /data/local/tmp/sl_pm_out 2>/dev/null)"
    fi
  done

  log "installing packaged manager $PKG"
  installed_ok=0
  if install_manager; then
    installed_ok=1
    ih=$(installed_manager_hash)
    if [ -n "$APK_HASH" ] && [ "$ih" != "$APK_HASH" ]; then
      # The packaged stub and the full manager share the signing key, so -r
      # can replace a stub that won the install race.
      log "installed manager hash mismatch (got ${ih:-unknown}); replacing with packaged APK"
      uninstall_manager "$PKG" >/dev/null 2>&1 || true
      if install_manager; then
        ih=$(installed_manager_hash)
      else
        installed_ok=0
      fi
    fi
  fi
  if [ "$installed_ok" = 1 ] && [ -n "$APK_HASH" ] && [ "$ih" != "$APK_HASH" ]; then
    installed_ok=0
    log "WARNING: installed manager APK hash mismatch after retry (got ${ih:-unknown}, want $APK_HASH)"
  fi
  if [ "$installed_ok" != 1 ]; then
    log "WARNING: pm install failed: $(tail -c 200 /data/local/tmp/sl_pm_out 2>/dev/null)"
    res "sl_magisk_pm=fail msg=\"$(tail -c 120 /data/local/tmp/sl_pm_out 2>/dev/null | tr '\n' ' ')\""
    [ "$removed" -gt 0 ] && res "sl_magisk_removed=$removed"
    return 1
  fi

  # Defense in depth: if any other Magisk manager package reappeared while we
  # were replacing the app (for example a stale stub from a concurrent su),
  # remove it so only the packaged HorizonX package remains.
  for p in $(manager_packages); do
    [ "$p" = "$PKG" ] && continue
    u=$(manager_uid "$p")
    case "$u" in ''|*[!0-9]*) u= ;; esac
    log "removing stale Magisk manager that reappeared: $p"
    if uninstall_manager "$p"; then
      removed=$((removed + 1))
      [ -n "$u" ] && removed_uids="$removed_uids $u"
    else
      log "WARNING: could not remove reappeared manager $p"
    fi
  done

  # Drop stale allow rows for the removed manager UIDs so a recycled app UID
  # cannot inherit root access. The newly installed manager is allowed again
  # by session.sh once the flow finishes.
  for u in $removed_uids; do
    timeout -k 2 8 "$MAGISKTMP/magisk64" --sqlite \
      "DELETE FROM policies WHERE uid=$u" >/dev/null 2>&1 || true
  done
  if [ "$removed" -gt 0 ]; then
    res "sl_magisk_removed=$removed"
  fi
  log "installed manager $PKG"
  res "sl_magisk_pm=ok"
  return 0
}

file_hash() {
  [ -f "$1" ] || return 0
  sha256sum "$1" 2>/dev/null | awk '{print $1}'
}

apk_entry_hash() {
  unzip -p "$APK" "$1" 2>/dev/null | sha256sum 2>/dev/null | awk '{print $1}'
}

# preserve_stub_apk() removes $MAGISKTMP/stub.apk on the first --post-fs-data.
# Whenever magiskd is restarted later, re-stage stub.apk from DATABIN so
# trusted_cert stays populated and Magisk Manager does not self-uninstall.
restage_stub_apk() {
  if [ -f "$DATABIN/stub.apk" ] && [ ! -f "$MAGISKTMP/stub.apk" ]; then
    cp -af "$DATABIN/stub.apk" "$MAGISKTMP/stub.apk" 2>/dev/null
    chmod 644 "$MAGISKTMP/stub.apk" 2>/dev/null
  fi
}

# Stop a supervisor left by an earlier root session before the full repair
# path replaces magiskd/binaries. Otherwise its own restart loop can race this
# script and bring magiskd back from stale files. session.sh starts a fresh
# guard after this payload succeeds.
stop_existing_guard() {
  [ -f /data/local/tmp/rootbeer_guard.pid ] || return 0
  gpid=$(cat /data/local/tmp/rootbeer_guard.pid 2>/dev/null | tr -d '\r\n')
  case "$gpid" in ''|*[!0-9]*) return 0 ;; esac
  kill -0 "$gpid" 2>/dev/null || return 0
  if tr '\0' ' ' <"/proc/$gpid/cmdline" 2>/dev/null | grep -q 'guard\.sh'; then
    log "stopping stale guard.sh (pid $gpid) before repairing magiskd"
    kill "$gpid" 2>/dev/null || true
    sleep 1
    kill -9 "$gpid" 2>/dev/null || true
  fi
}

restart_guard_after_fix() {
  [ "$FIX_MODE" = 1 ] || return 0
  if [ -f /data/local/tmp/rootbeer_guard.pid ]; then
    gp=$(cat /data/local/tmp/rootbeer_guard.pid 2>/dev/null | tr -d '\r\n')
    case "$gp" in
      ''|*[!0-9]*) ;;
      *)
        if kill -0 "$gp" 2>/dev/null && tr '\0' ' ' <"/proc/$gp/cmdline" 2>/dev/null | grep -q 'guard\.sh'; then
          return 0
        fi
        ;;
    esac
  fi
  if [ -f /data/local/tmp/guard.sh ]; then
    LD_PRELOAD= setsid sh /data/local/tmp/guard.sh "$(( ${RB_GUARD_HOURS:-12} * 3600 ))" </dev/null >/dev/null 2>&1 &
    log "restarted guard.sh for the live root session"
  else
    log "WARNING: guard.sh is missing; re-root the headset to restore the root guard"
  fi
}

prepare_intlroot_worker() {
  { echo "KEEPVERITY=true"; echo "KEEPFORCEENCRYPT=true"; echo "RECOVERYMODE=false"; } > "$INTLROOT/config"
  chmod 0777 "$INTLROOT/worker" 2>/dev/null
  for p in system system_ext vendor product odm oem vendor_dlkm odm_dlkm system_dlkm \
           my_product my_stock my_heytap my_carrier my_region my_bigball my_manifest; do
    mkdir -p "$INTLROOT/worker/$p" 2>/dev/null && chmod 0777 "$INTLROOT/worker/$p" 2>/dev/null
  done
}

# --- mount helpers -----------------------------------------------------------
# Toybox mount on this build does not implement --make-private; BusyBox does.
# $BB is extracted from the APK into /data/adb/magisk before any helper that
# needs it runs.
mounted_at() {
  awk -v m="$1" '$2 == m { f=1 } END { exit !f }' /proc/mounts 2>/dev/null
}

mounted_tmpfs_at() {
  awk -v m="$1" '$2 == m && $3 == "tmpfs" { f=1 } END { exit !f }' /proc/mounts 2>/dev/null
}

# BusyBox awk is the known-good implementation on this build; fall back to
# the system awk only before BusyBox has been extracted.
bb_awk() {
  if [ -x "$BB" ]; then
    "$BB" awk "$@"
  else
    awk "$@"
  fi
}

debug_ramdisk_mountinfo_line() {
  "$BB" awk -v m="$MAGISKTMP" '
    $5 == m || index($5, m "/") == 1 {
      sep = 0
      for (i = 7; i <= NF; i++) if ($i == "-") { sep = i; break }
      opt = ""
      for (i = 7; i < sep && i <= NF; i++) opt = opt (opt == "" ? "" : ",") $i
      print "id=" $1 " parent=" $2 " mp=" $5 " opt=[" opt "] fs=" (sep > 0 ? $(sep + 1) : "?")
    }
  ' /proc/self/mountinfo 2>/dev/null | tr '\n' ';'
}

mount_is_private() {
  awk -v m="$1" '
    $5 == m {
      seen = 1
      for (i = 7; i <= NF; i++) {
        if ($i == "-") break
        if ($i ~ /^(shared|master):/) prop = 1
      }
    }
    END { exit !(seen && !prop) }
  ' /proc/self/mountinfo 2>/dev/null
}

system_ext_overlay_in() {
  awk -v m=/system_ext/bin '$2 == m && $3 == "tmpfs" { f=1 } END { exit !f }' "$1" 2>/dev/null
}

# PID in the init/global mount namespace (kthreadd / rcu_tasks_kthre), used to
# inspect and clean mounts that propagated there before /debug_ramdisk was made
# private.
init_ns_pid() {
  ns_self=$(readlink /proc/self/ns/mnt 2>/dev/null)
  for p in 2 10 1; do
    [ -e "/proc/$p/ns/mnt" ] || continue
    ns_p=$(readlink "/proc/$p/ns/mnt" 2>/dev/null)
    [ -n "$ns_p" ] && [ "$ns_p" != "$ns_self" ] || continue
    echo "$p"
    return 0
  done
  return 1
}

# /system_ext/bin is a directory on the read-only /system_ext ext4 mount; the
# only legitimate thing there is the real file set. A Magisk tmpfs overlay has
# a different device number and injected applet links (su/magisk/...).
system_ext_bin_real() {
  mounted_at /system_ext/bin && return 1
  d_ext=$(stat -c '%d' /system_ext 2>/dev/null)
  d_bin=$(stat -c '%d' /system_ext/bin 2>/dev/null)
  [ -n "$d_ext" ] && [ "$d_ext" = "$d_bin" ] || return 1
  [ -f /system_ext/bin/parfait ] || return 1
  [ -f /system_ext/bin/settingsserver ] || return 1
  for n in su magisk magiskpolicy resetprop supolicy; do
    { [ -e "/system_ext/bin/$n" ] || [ -L "/system_ext/bin/$n" ]; } && return 1
  done
  return 0
}

# Magisk's inject_magisk_bins() chooses the PATH directory with the fewest files
# when no candidate already has su; on this device that is /system_ext/bin. Its
# commit_tmpfs() leaves a tmpfs overlay there that survives clean_mounts(), and
# after a daemon repair the bind-mounted magisk points at the old inode while
# PATH still resolves su there before /system/bin. Remove the overlay so apps
# resolve su to the /system/bin mirror that session.sh builds below. Also clean
# the init namespace in case an older run propagated the overlay there.
repair_system_ext_bin() {
  [ -x "$BB" ] || { log "WARNING: busybox missing; cannot repair /system_ext/bin"; return 1; }
  had=0
  i=0
  while [ "$i" -lt 4 ] && system_ext_overlay_in /proc/self/mounts; do
    had=1
    "$BB" umount -l /system_ext/bin 2>/dev/null || break
    i=$((i + 1))
  done
  if system_ext_overlay_in /proc/self/mounts; then
    log "WARNING: /system_ext/bin tmpfs overlay still mounted in current namespace"
    return 1
  fi
  # A mount under shared /system_ext propagates to peers (init namespace) and
  # slaves (zygotes/app namespaces). Unmounting one copy does not unmount the
  # others, so remove every remaining propagated copy via its namespace.
  rounds=0
  while [ "$rounds" -lt 4 ]; do
    files=$("$BB" awk -v m=/system_ext/bin '$2 == m { print FILENAME }' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
    [ -n "$files" ] || break
    moved=0
    seen=" "
    for f in $files; do
      [ -r "$f" ] || continue
      system_ext_overlay_in "$f" || continue
      p=${f#/proc/}; p=${p%/mounts}
      case "$p" in ''|*[!0-9]*) continue ;; esac
      ns=$(readlink "/proc/$p/ns/mnt" 2>/dev/null) || continue
      case "$seen" in *" $ns "*) continue ;; esac
      seen="$seen$ns "
      if "$BB" nsenter -t "$p" -m -- "$BB" umount -l /system_ext/bin 2>/dev/null; then
        had=1
        moved=1
      fi
    done
    [ "$moved" = 1 ] || break
    rounds=$((rounds + 1))
  done
  files=$("$BB" awk -v m=/system_ext/bin '$2 == m { print FILENAME }' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
  if [ -n "$files" ]; then
    cnt=0
    seen=" "
    for f in $files; do
      p=${f#/proc/}; p=${p%/mounts}
      case "$p" in ''|*[!0-9]*) continue ;; esac
      ns=$(readlink "/proc/$p/ns/mnt" 2>/dev/null) || ns="pid:$p"
      case "$seen" in *" $ns "*) continue ;; esac
      seen="$seen$ns "
      cnt=$((cnt + 1))
    done
    log "WARNING: /system_ext/bin overlay remains in $cnt mount namespace(s)"
    return 1
  fi
  if mounted_at /system_ext/bin; then
    log "WARNING: /system_ext/bin is still a mountpoint after cleanup"
    return 1
  fi
  if ! system_ext_bin_real; then
    log "WARNING: /system_ext/bin does not look like the real system directory"
    return 1
  fi
  ip=$(init_ns_pid)
  if [ -n "$ip" ] && [ -d "/proc/$ip/root/system_ext/bin" ]; then
    [ -f "/proc/$ip/root/system_ext/bin/parfait" ] || { log "WARNING: /system_ext/bin/parfait missing in init namespace"; return 1; }
    [ -f "/proc/$ip/root/system_ext/bin/settingsserver" ] || { log "WARNING: /system_ext/bin/settingsserver missing in init namespace"; return 1; }
    if [ -e "/proc/$ip/root/system_ext/bin/su" ] || [ -L "/proc/$ip/root/system_ext/bin/su" ]; then
      log "WARNING: /system_ext/bin/su visible in init namespace"
      return 1
    fi
  fi
  for z in $(pidof zygote64 zygote 2>/dev/null); do
    [ -d "/proc/$z/root/system_ext/bin" ] || continue
    [ -f "/proc/$z/root/system_ext/bin/parfait" ] || { log "WARNING: /system_ext/bin/parfait missing in zygote $z namespace"; return 1; }
    [ -f "/proc/$z/root/system_ext/bin/settingsserver" ] || { log "WARNING: /system_ext/bin/settingsserver missing in zygote $z namespace"; return 1; }
    if [ -e "/proc/$z/root/system_ext/bin/su" ] || [ -L "/proc/$z/root/system_ext/bin/su" ]; then
      log "WARNING: /system_ext/bin/su visible in zygote $z namespace"
      return 1
    fi
  done
  if [ "$had" = 1 ]; then
    log "removed /system_ext/bin tmpfs overlay; real ext4 directory restored"
  fi
  return 0
}

# Only ever change propagation on a real mountpoint. Running make-private on a
# plain directory would make the shared root mount private and stop the
# /system/bin mirror from propagating to zygote/apps.
make_debug_ramdisk_private() {
  [ -x "$BB" ] || return 1
  mounted_at "$MAGISKTMP" || return 1
  "$BB" mount --make-private "$MAGISKTMP" 2>/dev/null
}

# Print the major:minor device of the topmost Magisk tmpfs at $MAGISKTMP in
# this namespace, but only when it is a private root tmpfs named "magisk".
# The topmost mount is the one with no child mount at the same mountpoint in
# the parent chain; mount IDs are not monotonic with stacking order.
magisk_tmpfs_dev() {
  bb_awk -v m="$MAGISKTMP" '
    $5 == m {
      n++
      id[n] = $1; par[n] = $2; dev[n] = $3; root[n] = $4
      sep = 0; shared = 0
      for (i = 7; i <= NF; i++) {
        if ($i == "-") { sep = i; break }
        if ($i ~ /^(shared|master):/) shared = 1
      }
      fst[n] = (sep > 0 ? $(sep + 1) : "")
      src[n] = (sep > 0 ? $(sep + 2) : "")
      sh[n] = shared
    }
    END {
      if (n == 0) exit
      for (i = 1; i <= n; i++) haschild[par[i]] = 1
      top = 0
      for (i = 1; i <= n; i++) if (!haschild[id[i]]) top = i
      if (top && !sh[top] && root[top] == "/" && fst[top] == "tmpfs" && src[top] == "magisk") print dev[top]
    }
  ' /proc/self/mountinfo 2>/dev/null
}

# True when this namespace has exactly one private tmpfs at /debug_ramdisk
# (the live Magisk tmpfs), no child mounts beneath it, and no shared mount at
# or below the path.
debug_ramdisk_self_ok() {
  bb_awk -v m="$MAGISKTMP" '
    $5 == m || index($5, m "/") == 1 {
      if (index($5, m "/") == 1) bad = 1
      sep = 0; shared = 0
      for (i = 7; i <= NF; i++) {
        if ($i == "-") { sep = i; break }
        if ($i ~ /^(shared|master):/) shared = 1
      }
      if (shared) any_shared = 1
      if ($5 == m) {
        n++
        id[n] = $1; par[n] = $2; root[n] = $4
        fst = (sep > 0 ? $(sep + 1) : "")
        fst[n] = fst
        if (fst == "tmpfs") {
          ntmp++
          if (sep <= 0 || root[n] != "/" || $(sep + 2) != "magisk") bad = 1
        }
      }
    }
    END {
      if (n == 0) exit 1
      for (i = 1; i <= n; i++) haschild[par[i]] = 1
      top = 0
      for (i = 1; i <= n; i++) if (!haschild[id[i]]) top = i
      exit (top && !bad && !any_shared && ntmp == 1 && fst[top] == "tmpfs") ? 0 : 1
    }
  ' /proc/self/mountinfo 2>/dev/null
}

# True when a namespace's mountinfo still shows a real Magisk leak at
# /debug_ramdisk: any child mount beneath it, a shared/master tmpfs at the
# path, or a tmpfs that is not the current private root Magisk tmpfs
# superblock. A bare bind of the empty base directory is harmless and
# excluded. Intentional private bridge binds of the current Magisk tmpfs in
# zygote/app namespaces are accepted (stacked identical private binds of the
# same superblock expose nothing extra; self and zygotes still require one).
debug_ramdisk_leak_in() {
  _lt_dev=$(magisk_tmpfs_dev)
  bb_awk -v m="$MAGISKTMP" -v wantdev="$_lt_dev" '
    $5 == m || index($5, m "/") == 1 {
      if (index($5, m "/") == 1) { bad = 1; next }
      sep = 0; shared = 0
      for (i = 7; i <= NF; i++) {
        if ($i == "-") { sep = i; break }
        if ($i ~ /^(shared|master):/) shared = 1
      }
      fst = (sep > 0 ? $(sep + 1) : "")
      src = (sep > 0 ? $(sep + 2) : "")
      if (fst == "tmpfs") {
        ntmp++
        if (shared) bad = 1
        if (wantdev == "" || $3 != wantdev) bad = 1
        if ($4 != "/" || src != "magisk") bad = 1
      }
      n++
      id[n] = $1; par[n] = $2; fst[n] = fst
    }
    END {
      if (n > 0) {
        for (i = 1; i <= n; i++) haschild[par[i]] = 1
        top = 0
        for (i = 1; i <= n; i++) if (!haschild[id[i]]) top = i
        if (ntmp > 0 && (!top || fst[top] != "tmpfs")) bad = 1
      }
      exit bad ? 0 : 1
    }
  ' "$1" 2>/dev/null
}

# Remove real leaks (shared/unexpected tmpfs at /debug_ramdisk or any mount
# beneath it) from other namespaces. Bare propagated copies of the empty base
# directory and the intentional private root tmpfs bind in a zygote/app
# namespace are harmless and deliberately left alone. Important: unmounting a
# /debug_ramdisk mount in a peer namespace where the root mount is shared with
# us also propagates to our own /debug_ramdisk mount, so only call this when
# this namespace has no /debug_ramdisk mount that must survive.
sweep_debug_ramdisk_copies() {
  [ -x "$BB" ] || return 1
  _dc_self=$(readlink /proc/self/ns/mnt 2>/dev/null) || return 1
  _dc_total=0
  _dc_left_ns=0
  _dc_rounds=0
  while [ "$_dc_rounds" -lt 16 ]; do
    _dc_files=$("$BB" awk -v m="$MAGISKTMP" '
      $2 == m || index($2, m "/") == 1 { print FILENAME }
    ' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
    [ -n "$_dc_files" ] || break
    _dc_moved=0
    _dc_done_ns=" "
    for _dc_f in $_dc_files; do
      [ -r "$_dc_f" ] || continue
      _dc_p=${_dc_f#/proc/}; _dc_p=${_dc_p%/mounts}
      case "$_dc_p" in ''|*[!0-9]*) continue ;; esac
      _dc_ns=$(readlink "/proc/$_dc_p/ns/mnt" 2>/dev/null) || continue
      [ "$_dc_ns" != "$_dc_self" ] || continue
      case "$_dc_done_ns" in *" $_dc_ns "*) continue ;; esac
      debug_ramdisk_leak_in "/proc/$_dc_p/mountinfo" || continue
      _dc_mp=$("$BB" awk -v m="$MAGISKTMP" '
        $5 == m || index($5, m "/") == 1 {
          if (length($5) > max) { max = length($5); line = $5 }
        }
        END { if (line != "") print line }
      ' "/proc/$_dc_p/mountinfo" 2>/dev/null)
      [ -n "$_dc_mp" ] || continue
      if "$BB" nsenter -t "$_dc_p" -m -- "$BB" umount -l "$_dc_mp" 2>/dev/null; then
        _dc_total=$((_dc_total + 1))
        _dc_moved=1
        _dc_done_ns="$_dc_done_ns$_dc_ns "
      fi
    done
    [ "$_dc_moved" = 1 ] || break
    _dc_rounds=$((_dc_rounds + 1))
  done
  _dc_left=$("$BB" awk -v m="$MAGISKTMP" '
    $2 == m || index($2, m "/") == 1 { print FILENAME }
  ' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
  if [ -n "$_dc_left" ]; then
    _dc_seen=" "
    for _dc_f in $_dc_left; do
      [ -r "$_dc_f" ] || continue
      _dc_p=${_dc_f#/proc/}; _dc_p=${_dc_p%/mounts}
      case "$_dc_p" in ''|*[!0-9]*) continue ;; esac
      _dc_ns=$(readlink "/proc/$_dc_p/ns/mnt" 2>/dev/null) || continue
      [ "$_dc_ns" != "$_dc_self" ] || continue
      case "$_dc_seen" in *" $_dc_ns "*) continue ;; esac
      _dc_seen="$_dc_seen$_dc_ns "
      if debug_ramdisk_leak_in "/proc/$_dc_p/mountinfo"; then
        _dc_left_ns=$((_dc_left_ns + 1))
      fi
    done
  fi
  [ "$_dc_total" -gt 0 ] && log "removed $_dc_total leaked $MAGISKTMP mount(s) from other namespaces"
  if [ "$_dc_left_ns" -gt 0 ]; then
    log "WARNING: $MAGISKTMP tmpfs/child mount still visible in $_dc_left_ns other mount namespace(s)"
    return 1
  fi
  return 0
}

# Tear down every mount at or below /debug_ramdisk in this namespace and all
# other namespaces before a fresh install. This intentionally removes bare
# bind copies too, so a rebuild starts from a clean mount table. Must only run
# in the full-repair path, before the new private mount is created.
teardown_debug_ramdisk_all() {
  [ -x "$BB" ] || return 1
  log "tearing down stale $MAGISKTMP mounts before rebuild"
  _td_self=$(readlink /proc/self/ns/mnt 2>/dev/null) || return 1
  _td_n=0
  while [ "$_td_n" -lt 64 ]; do
    _td_mp=$("$BB" awk -v m="$MAGISKTMP" '
      $5 == m || index($5, m "/") == 1 {
        if (length($5) > max) { max = length($5); line = $5 }
      }
      END { if (line != "") print line }
    ' /proc/self/mountinfo 2>/dev/null)
    [ -n "$_td_mp" ] || break
    "$BB" umount -l "$_td_mp" 2>/dev/null || break
    _td_n=$((_td_n + 1))
  done
  [ "$_td_n" -gt 0 ] && log "removed $_td_n stale $MAGISKTMP mount(s) in current namespace"
  _td_total=0
  _td_rounds=0
  while [ "$_td_rounds" -lt 16 ]; do
    _td_files=$("$BB" awk -v m="$MAGISKTMP" '
      $2 == m || index($2, m "/") == 1 { print FILENAME }
    ' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
    [ -n "$_td_files" ] || break
    _td_moved=0
    _td_done_ns=" "
    for _td_f in $_td_files; do
      [ -r "$_td_f" ] || continue
      _td_p=${_td_f#/proc/}; _td_p=${_td_p%/mounts}
      case "$_td_p" in ''|*[!0-9]*) continue ;; esac
      _td_ns=$(readlink "/proc/$_td_p/ns/mnt" 2>/dev/null) || continue
      [ "$_td_ns" != "$_td_self" ] || continue
      case "$_td_done_ns" in *" $_td_ns "*) continue ;; esac
      _td_mp=$("$BB" awk -v m="$MAGISKTMP" '
        $5 == m || index($5, m "/") == 1 {
          if (length($5) > max) { max = length($5); line = $5 }
        }
        END { if (line != "") print line }
      ' "/proc/$_td_p/mountinfo" 2>/dev/null)
      [ -n "$_td_mp" ] || continue
      if "$BB" nsenter -t "$_td_p" -m -- "$BB" umount -l "$_td_mp" 2>/dev/null; then
        _td_total=$((_td_total + 1))
        _td_moved=1
        _td_done_ns="$_td_done_ns$_td_ns "
      fi
    done
    [ "$_td_moved" = 1 ] || break
    _td_rounds=$((_td_rounds + 1))
  done
  [ "$_td_total" -gt 0 ] && log "removed $_td_total stale $MAGISKTMP mount(s) from other namespaces"
  _td_left_self=$("$BB" awk -v m="$MAGISKTMP" '
    $5 == m || index($5, m "/") == 1 { n++ }
    END { print n + 0 }
  ' /proc/self/mountinfo 2>/dev/null)
  if [ "${_td_left_self:-0}" != 0 ]; then
    log "WARNING: $MAGISKTMP still has $_td_left_self mount(s) in current namespace after teardown"
    return 1
  fi
  _td_left_files=$("$BB" awk -v m="$MAGISKTMP" '
    $2 == m || index($2, m "/") == 1 { print FILENAME }
  ' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
  if [ -n "$_td_left_files" ]; then
    _td_left_ns=0
    _td_seen=" "
    for _td_f in $_td_left_files; do
      [ -r "$_td_f" ] || continue
      _td_p=${_td_f#/proc/}; _td_p=${_td_p%/mounts}
      case "$_td_p" in ''|*[!0-9]*) continue ;; esac
      _td_ns=$(readlink "/proc/$_td_p/ns/mnt" 2>/dev/null) || continue
      case "$_td_seen" in *" $_td_ns "*) continue ;; esac
      _td_seen="$_td_seen$_td_ns "
      _td_left_ns=$((_td_left_ns + 1))
    done
    log "WARNING: $MAGISKTMP stale mounts remain in $_td_left_ns other mount namespace(s)"
    return 1
  fi
  return 0
}

# True only when the topmost /debug_ramdisk mount here is a private tmpfs
# with no child mounts/shared mounts, and every other namespace has only the
# underlying base directory, a bare empty bind, or the intentional private
# root tmpfs bind of the same Magisk superblock in zygote/app namespaces.
debug_ramdisk_privacy_ok() {
  [ -x "$BB" ] || return 1
  _dp_why=""
  if ! debug_ramdisk_self_ok; then
    _dp_why="self-top-not-private-tmpfs-or-shared-mount"
    return 1
  fi
  _dp_self=$(readlink /proc/self/ns/mnt 2>/dev/null) || return 1
  _dp_files=$(bb_awk -v m="$MAGISKTMP" '
    $2 == m || index($2, m "/") == 1 { print FILENAME }
  ' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
  for _dp_f in $_dp_files; do
    [ -r "$_dp_f" ] || continue
    _dp_p=${_dp_f#/proc/}; _dp_p=${_dp_p%/mounts}
    case "$_dp_p" in ''|*[!0-9]*) continue ;; esac
    _dp_ns=$(readlink "/proc/$_dp_p/ns/mnt" 2>/dev/null) || continue
    [ "$_dp_ns" = "$_dp_self" ] && continue
    if debug_ramdisk_leak_in "/proc/$_dp_p/mountinfo"; then
      _dp_why="other-ns pid=$_dp_p ns=$_dp_ns"
      return 1
    fi
  done
  return 0
}

# Unmount leaked worker mounts in the current namespace, deepest first.
sweep_worker_here() {
  [ -x "$BB" ] || return 0
  prefix="$INTLROOT/worker"
  found=0
  n=0
  while [ "$n" -lt 64 ]; do
    mp=$("$BB" awk -v p="$prefix" '
      $5 == p || index($5, p "/") == 1 {
        if (length($5) > max) { max = length($5); line = $5 }
      }
      END { if (line != "") print line }
    ' /proc/self/mountinfo 2>/dev/null)
    [ -n "$mp" ] || break
    "$BB" umount -l "$mp" 2>/dev/null || break
    found=$((found + 1))
    n=$((n + 1))
  done
  [ "$found" -gt 0 ] && log "removed $found leaked worker mount(s) in current namespace"
  return 0
}

# Remove exact leftover non-Magisk temp directories when they are not mounts.
cleanup_stale_magisk_dirs() {
  for d in "$INTLROOT/proptarget" "$INTLROOT/propw"; do
    [ -e "$d" ] || [ -L "$d" ] || continue
    if mounted_at "$d"; then
      log "WARNING: unexpected mountpoint $d left in place"
    elif rm -rf "$d" 2>/dev/null; then
      log "removed leftover $d"
    fi
  done
  return 0
}

# Sweep leaked worker mounts from every mount namespace (init, zygotes and any
# app namespace that inherited a copy before /debug_ramdisk became private).
sweep_worker_leaks() {
  [ -x "$BB" ] || return 0
  sweep_worker_here
  prefix="$INTLROOT/worker"
  total=0
  rounds=0
  while [ "$rounds" -lt 6 ]; do
    files=$("$BB" awk -v p="$prefix" '
      $2 == p || index($2, p "/") == 1 { print FILENAME }
    ' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
    [ -n "$files" ] || break
    moved=0
    seen=" "
    for f in $files; do
      [ -r "$f" ] || continue
      p=${f#/proc/}; p=${p%/mounts}
      case "$p" in ''|*[!0-9]*) continue ;; esac
      ns=$(readlink "/proc/$p/ns/mnt" 2>/dev/null) || continue
      case "$seen" in *" $ns "*) continue ;; esac
      seen="$seen$ns "
      mp=$("$BB" awk -v p="$prefix" '
        $5 == p || index($5, p "/") == 1 {
          if (length($5) > max) { max = length($5); line = $5 }
        }
        END { if (line != "") print line }
      ' "/proc/$p/mountinfo" 2>/dev/null)
      [ -n "$mp" ] || continue
      if "$BB" nsenter -t "$p" -m -- "$BB" umount -l "$mp" 2>/dev/null; then
        total=$((total + 1))
        moved=1
      fi
    done
    [ "$moved" = 1 ] || break
    rounds=$((rounds + 1))
  done
  [ "$total" -gt 0 ] && log "removed $total leaked worker mount(s) from other namespaces"
  cleanup_stale_magisk_dirs
  return 0
}

# Mount a fresh private worker tmpfs for a boot stage. Magisk's clean_mounts()
# unmounts worker after every post-fs-data, and a retry/restart needs it back.
fresh_worker_tmpfs() {
  [ -x "$BB" ] || { log "WARNING: busybox missing; cannot prepare worker tmpfs"; return 1; }
  mkdir -p "$INTLROOT/device" 2>/dev/null || return 1
  if mounted_at "$INTLROOT/modules"; then
    "$BB" umount -l "$INTLROOT/modules" 2>/dev/null
  fi
  sweep_worker_here
  if mounted_at "$INTLROOT/worker"; then
    log "WARNING: previous worker tmpfs is still mounted"
    return 1
  fi
  rm -rf "$INTLROOT/worker" 2>/dev/null
  mkdir -p "$INTLROOT/worker" 2>/dev/null || return 1
  if ! "$BB" mount -t tmpfs -o mode=0755 magisk "$INTLROOT/worker" 2>/dev/null; then
    log "WARNING: worker tmpfs mount failed"
    return 1
  fi
  if ! "$BB" mount --make-rprivate "$INTLROOT/worker" 2>/dev/null; then
    if ! "$BB" mount --make-private "$INTLROOT/worker" 2>/dev/null; then
      log "WARNING: make-private on worker failed"
      return 1
    fi
  fi
  log "mounted private worker tmpfs"
  prepare_intlroot_worker
  return 0
}

# Drop worker/module tmpfs leftovers after a boot stage returns.
cleanup_runtime_mounts() {
  [ -x "$BB" ] || return 0
  if mounted_at "$INTLROOT/modules"; then
    "$BB" umount -l "$INTLROOT/modules" 2>/dev/null
  fi
  sweep_worker_here
  cleanup_stale_magisk_dirs
  return 0
}

# --- 1. prerequisites --------------------------------------------------------
[ "$(id -u 2>/dev/null)" = 0 ] || die prereq not_root

# --- 1b. HARD SAFETY GUARD: never write to a system partition ----------------
# This payload is runtime-only. It writes to /data (magisk binaries, DB, logs)
# and to tmpfs mounts; it must never write to /system, /vendor, /product,
# /system_ext, /odm or their dlkm/my_* companions. Those are read-only block
# mounts, and we treat "writable" as a fatal condition: if anything remounted
# one rw, stop immediately rather than risk a partition write / brick.
# (/system/bin is deliberately excluded -- it is our own in-memory tmpfs mirror,
# built from read-only bind mounts, not the underlying partition.)
assert_partitions_ro() {
  bad=""
  # This device is system-as-root: the system partition (dm-14) is mounted at
  # `/`, and `/system` is just a directory inside it. Check both, plus every
  # other read-only partition.
  for p in / /system /system_ext /vendor /product /odm /oem \
           /vendor_dlkm /odm_dlkm /system_dlkm \
           /my_product /my_stock /my_heytap /my_carrier /my_region \
           /my_bigball /my_manifest; do
    line=$(awk -v m="$p" '$2 == m {print; exit}' /proc/mounts 2>/dev/null)
    [ -n "$line" ] || continue
    opts=$(printf '%s\n' "$line" | awk '{print $4}')
    case ",$opts," in
      *,ro,*) : ;;
      *) bad="$bad $p(rw)" ;;
    esac
  done
  if [ -n "$bad" ]; then
    die safety "system partition(s) writable:$bad -- refusing to run (no partition writes allowed)"
  fi
  log "safety: system partitions all read-only; partition writes disabled"
  res "sl_magisk_partitions=ro"
}
assert_partitions_ro

# Belt-and-braces: this is a runtime injector, so any flash/partition-write tool
# invocation is a bug. Refuse if one is on PATH so it cannot be reached by
# accident from this shell.
if command -v fastboot >/dev/null 2>&1; then
  die safety "fastboot present in PATH; refusing to run an injector beside a flashing tool"
fi

enf=$(cat /sys/fs/selinux/enforce 2>/dev/null || echo "?")
if [ "$enf" != 0 ]; then
  log "WARNING: SELinux enforce=$enf (expected 0); daemon context work may be denied"
  res "sl_magisk_selinux=$enf"
fi

# The host one-click is the only thing that stages the APK (this device has
# no curl).
[ -f "$APK" ] || die apk "not found at $APK -- the host one-click must stage HorizonX-Magisk.apk"
log "using apk: $APK ($(wc -c < "$APK" 2>/dev/null) bytes)"
res "sl_magisk_apk=$APK"
APK_HASH=$(sha256sum "$APK" 2>/dev/null | awk '{print $1}')
if [ -z "$APK_HASH" ]; then
  log "WARNING: could not hash staged APK; installed-manager hash check will be skipped"
fi

command -v unzip >/dev/null 2>&1 || die tools "no unzip on device (need it to extract magisk binaries)"

mount | grep -q ' /data ' 2>/dev/null || grep -q ' /data ' /proc/mounts 2>/dev/null \
  || die prereq "/data not mounted"

# Retire any supervisor left by an earlier session before the healthy or
# repair path touches mounts. session.sh starts a fresh guard afterwards.
stop_existing_guard
if [ "$FIX_MODE" = 1 ]; then
  trap restart_guard_after_fix EXIT INT TERM
fi

# --- 2. idempotency: already active AND healthy? -----------------------------
# Do not return just because a process named magiskd exists. A stale daemon
# from a failed earlier run can survive while its tmpfs, DB, manager or prompt
# shim is broken. Trusting it made the next root session look successful and
# then fail the moment an app asked for su. Verify each moving part first; if
# any check fails, fall through to the full idempotent repair path below.
if pgrep -x magiskd >/dev/null 2>&1; then
  healthy=1
  [ -e "$INTLROOT" ] || healthy=0
  [ -x "$MAGISKTMP/magisk64" ] || healthy=0
  [ -x "$DATABIN/busybox" ] || healthy=0
  [ -x "$DATABIN/magisk64" ] || healthy=0
  [ -e "$DOMAIN_SU" ] || ln -sf ./magisk64 "$DOMAIN_SU" 2>/dev/null
  pm_run path "$PKG" >/dev/null 2>&1 || healthy=0
  # A running daemon keeps its own APP_PACKAGE_NAME, trusted certificate and
  # stub FD cached from when it started. If its binaries or stub differ from
  # the ones bundled in this APK, it can race manager replacement by
  # reinstalling a stale stub (even under the old package name). Require an
  # exact match so stale installs take the full repair path and restart
  # magiskd from the packaged binaries instead of being trusted.
  if [ "$healthy" = 1 ]; then
    for item in \
      "lib/arm64-v8a/libmagisk.so:$MAGISKTMP/magisk64" \
      "lib/arm64-v8a/libmagisk.so:$DATABIN/magisk64" \
      "lib/arm64-v8a/libmagiskboot.so:$DATABIN/magiskboot" \
      "lib/arm64-v8a/libmagiskinit.so:$DATABIN/magiskinit" \
      "lib/arm64-v8a/libmagiskpolicy.so:$DATABIN/magiskpolicy" \
      "lib/arm64-v8a/libbusybox.so:$DATABIN/busybox" \
      "assets/stub.apk:$DATABIN/stub.apk"; do
      entry=${item%%:*}
      target=${item#*:}
      want=$(apk_entry_hash "$entry")
      have=$(file_hash "$target")
      if [ -z "$want" ] || [ "$want" != "$have" ]; then
        log "stale Magisk runtime file: $target (full repair required)"
        healthy=0
      fi
    done
  fi
  # A SELECT succeeds on a 0000/read-only database, which is exactly the
  # "grants do not stick" failure. The CLI exits 0 even when SQLite rejects a
  # write, so prove persistence by reading a sentinel back instead of trusting
  # the exit status. Retry once in case a live daemon briefly holds the DB.
  if ! db_write_probe "$MAGISKTMP/magisk64"; then
    sleep 1
    db_write_probe "$MAGISKTMP/magisk64" || healthy=0
  fi

  # Mount health: /debug_ramdisk must stay a private mountpoint, no stale
  # /system_ext/bin overlay may shadow the real ext4 directory, and no worker
  # mount from an older run may be left in any mount namespace.
  if [ "$healthy" = 1 ]; then
    if mounted_tmpfs_at "$MAGISKTMP"; then
      if ! make_debug_ramdisk_private; then
        log "WARNING: could not make $MAGISKTMP private; full repair required"
        healthy=0
      fi
    else
      log "$MAGISKTMP is not a mounted tmpfs; full repair required"
      healthy=0
    fi
  fi
  if [ "$healthy" = 1 ]; then
    if mounted_at /system_ext/bin || ! system_ext_bin_real; then
      log "stale /system_ext/bin overlay detected; repairing before healthy check"
    fi
    # Always scan every namespace: a propagated copy can survive in a zygote
    # or the kernel-thread namespace even when our own view looks clean.
    repair_system_ext_bin || healthy=0
  fi
  if [ "$healthy" = 1 ]; then
    cleanup_runtime_mounts
    sweep_worker_leaks
    if ! debug_ramdisk_privacy_ok; then
      log "WARNING: /debug_ramdisk privacy check failed ($_dp_why); full repair required"
      healthy=0
    fi
  fi

  dpid=$(pgrep -x magiskd | head -n 1)
  # A daemon started before the shim was pushed cannot answer new prompts.
  # Restart it once so LD_PRELOAD reaches magiskd; this does not touch the
  # exploit's parked processes or any mounts.
  if [ "$healthy" = 1 ] && [ -n "$SHIM" ] && [ -n "$dpid" ] &&
     ! grep -q 'librootbeer_su.so' "/proc/$dpid/maps" 2>/dev/null; then
    log "restarting magiskd so it loads the su-prompt shim"
    stage_begin
    for p in $(pgrep -x magiskd); do kill -9 "$p" 2>/dev/null; done
    sleep 1
    restage_stub_apk
    chmod 600 "$SECURE_DIR/magisk.db" 2>/dev/null
    make_debug_ramdisk_private || true
    repair_system_ext_bin || log "WARNING: /system_ext/bin repair before shim restart failed"
    fresh_worker_tmpfs || log "WARNING: worker tmpfs setup failed before shim restart"
    "$MAGISKTMP/magisk64" --post-fs-data >/dev/null 2>&1
    repair_system_ext_bin || log "WARNING: /system_ext/bin repair after shim restart failed"
    cleanup_runtime_mounts
    sweep_worker_leaks
    if ! debug_ramdisk_privacy_ok; then
      log "WARNING: /debug_ramdisk privacy check failed after shim restart ($_dp_why); full repair required"
      healthy=0
    fi
    stage_end
    wait_magiskd || healthy=0
    dpid=$(pgrep -x magiskd | head -n 1)
  fi

  if [ "$healthy" = 1 ] && pgrep -x magiskd >/dev/null 2>&1; then
    # A live daemon can still be paired with Magisk's 82 KB stub manager (the
    # --boot-complete fallback). Verify/install the full manager before
    # declaring the install healthy so the session's app-UID check has a real
    # manager package to test with.
    if ! ensure_manager; then
      log "manager check failed on healthy daemon; running the full repair path"
      healthy=0
    fi
  fi

  # Zygisk fix: flip the Magisk DB setting and restart only the daemon, using
  # the SAME live /debug_ramdisk tmpfs and the same magisk64 inode. Replacing
  # the tmpfs would make the running /system/bin mirror point at the old inode
  # and break app/ADB su until the guard rebuilt it. This is the same proven
  # daemon-restart pattern used above for the su-prompt shim, plus the boot
  # stages after post-fs-data so the zygisk loader is injected and armed.
  if [ "$healthy" = 1 ] && [ "$FIX_MODE" = 1 ] && pgrep -x magiskd >/dev/null 2>&1; then
    # Keep going even when Zygisk is already active. A Zygisk module installed after
    # the last boot (e.g. Vector) needs Magisk's post-fs-data/service stages rerun so
    # its service.sh can start the module daemon; returning early here leaves that
    # daemon unstarted and looks like Vector "refusing" to start.
    log "zygisk fix: reloading Zygisk and module services (restarting magiskd on the same tmpfs and binaries)"
    if ! "$MAGISKTMP/magisk64" --sqlite "INSERT OR REPLACE INTO settings(key,value) VALUES('zygisk',1)" >/dev/null 2>&1; then
      die zygisk_db "could not enable zygisk in Magisk settings"
    fi
    for p in $(pgrep -x magiskd); do kill -9 "$p" 2>/dev/null; done
    sleep 1
    stage_begin
    restage_stub_apk
    chmod 600 "$SECURE_DIR/magisk.db" 2>/dev/null
    make_debug_ramdisk_private || log "WARNING: could not make $MAGISKTMP private before zygisk repair"
    repair_system_ext_bin || log "WARNING: /system_ext/bin repair before zygisk repair failed"
    fresh_worker_tmpfs || log "WARNING: worker tmpfs setup failed before zygisk repair"
    "$MAGISKTMP/magisk64" --daemon </dev/null >/dev/null 2>&1 &
    wait_magiskd || die daemon "magiskd did not start for zygisk repair"
    "$MAGISKTMP/magisk64" --post-fs-data 2>/data/local/tmp/sl_pfd_err
    repair_system_ext_bin || log "WARNING: /system_ext/bin repair after zygisk post-fs-data failed"
    cleanup_runtime_mounts
    sweep_worker_leaks
    stage_end
    if ! wait_magiskd; then
      log "magiskd not running after zygisk post-fs-data; retrying once"
      sleep 1
      stage_begin
      restage_stub_apk
      fresh_worker_tmpfs || log "WARNING: worker tmpfs setup failed before zygisk retry"
      "$MAGISKTMP/magisk64" --post-fs-data 2>>/data/local/tmp/sl_pfd_err
      repair_system_ext_bin || log "WARNING: /system_ext/bin repair after zygisk retry failed"
      cleanup_runtime_mounts
      sweep_worker_leaks
      stage_end
    fi
    wait_magiskd || die daemon "magiskd not running after zygisk post-fs-data: $(head -c 200 /data/local/tmp/sl_pfd_err 2>/dev/null)"
    # post-fs-data's restorecon() may have chmodded magisk.db to 0000 after the
    # daemon opened it, leaving a read-only DB handle. Magisk's own sqlite CLI
    # exits 0 on that failure, so verify the write persisted and repair once.
    chmod 600 "$SECURE_DIR/magisk.db" 2>/dev/null
    if ! db_write_probe "$MAGISKTMP/magisk64"; then
      log "WARNING: magisk.db write did not persist after Zygisk post-fs-data; restarting magiskd"
      stage_begin
      for p in $(pgrep -x magiskd); do kill -9 "$p" 2>/dev/null; done
      sleep 1
      restage_stub_apk
      chmod 600 "$SECURE_DIR/magisk.db" 2>/dev/null
      make_debug_ramdisk_private || log "WARNING: could not make $MAGISKTMP private before Zygisk DB repair"
      repair_system_ext_bin || log "WARNING: /system_ext/bin repair before Zygisk DB repair failed"
      fresh_worker_tmpfs || log "WARNING: worker tmpfs setup failed before Zygisk DB repair"
      "$MAGISKTMP/magisk64" --daemon </dev/null >/dev/null 2>&1 &
      wait_magiskd || die daemon "magiskd did not start for Zygisk DB repair"
      "$MAGISKTMP/magisk64" --sqlite "INSERT OR REPLACE INTO settings(key,value) VALUES('zygisk',1)" >/dev/null 2>&1
      "$MAGISKTMP/magisk64" --post-fs-data 2>>/data/local/tmp/sl_pfd_err
      repair_system_ext_bin || log "WARNING: /system_ext/bin repair after Zygisk DB repair failed"
      cleanup_runtime_mounts
      sweep_worker_leaks
      stage_end
      chmod 600 "$SECURE_DIR/magisk.db" 2>/dev/null
      if db_write_probe "$MAGISKTMP/magisk64"; then
        log "magisk.db writable after Zygisk DB repair"
      else
        log "WARNING: magisk.db still not writable after Zygisk DB repair"
      fi
    fi
    "$MAGISKTMP/magisk64" --sqlite "INSERT OR REPLACE INTO policies(uid,policy,until,logging,notification) VALUES(2000,2,0,0,0)" >/dev/null 2>&1 || true
    "$MAGISKTMP/magisk64" --sqlite "INSERT OR REPLACE INTO settings(key,value) VALUES('bootloop',0)" >/dev/null 2>&1 || true
    "$MAGISKTMP/magisk64" --service 2>/dev/null || log "WARNING: --service returned nonzero"
    "$MAGISKTMP/magisk64" --boot-complete 2>/dev/null || log "WARNING: --boot-complete returned nonzero"
    ZYG_LIB=""
    if [ -e /system/lib64/libzygisk.so ]; then
      ZYG_LIB=/system/lib64/libzygisk.so
    elif [ -e /system/lib/libzygisk.so ]; then
      ZYG_LIB=/system/lib/libzygisk.so
    fi
    if [ -z "$ZYG_LIB" ]; then
      die zygisk_lib "libzygisk.so was not injected after post-fs-data"
    fi
    "$MAGISKTMP/magisk64" --zygote-restart >/dev/null 2>&1 || log "WARNING: --zygote-restart failed"
    ZYG_STATE=$(zygisk_state)
    ver=$("$MAGISKTMP/magisk64" -c 2>/dev/null || echo "?")
    mods=$(ls -1 "$SECURE_DIR/modules" 2>/dev/null | wc -l 2>/dev/null || echo 0)
    mgr=$(pm_run path "$PKG" >/dev/null 2>&1 && echo installed || echo MISSING)
    log "zygisk repair done: state=$ZYG_STATE lib=$ZYG_LIB ver=$ver modules=$mods manager=$mgr"
    case "$ZYG_STATE" in
      armed|active) : ;;
      *) die zygisk_arm "Zygisk did not arm (state=$ZYG_STATE)" ;;
    esac
    res "sl_magisk=ok ver=$ver modules=$mods manager=$mgr daemon=up zygisk_fix=1"
    res "sl_magisk_zygisk=$ZYG_STATE lib=$ZYG_LIB"
    exit 0
  fi

  if [ "$healthy" = 1 ] && pgrep -x magiskd >/dev/null 2>&1; then
    ver=$("$MAGISKTMP/magisk64" -c 2>/dev/null || echo "?")
    # Keep adb-shell su working without a prompt so the host verifies root.
    # App UIDs still get the normal policy (the manager is allowed explicitly).
    "$MAGISKTMP/magisk64" --sqlite \
      "INSERT OR REPLACE INTO policies(uid,policy,until,logging,notification) VALUES(2000,2,0,0,0)" \
      >/dev/null 2>&1
    "$MAGISKTMP/magisk64" --sqlite \
      "INSERT OR REPLACE INTO settings(key,value) VALUES('bootloop',0)" \
      >/dev/null 2>&1
    "$MAGISKTMP/magisk64" --sqlite \
      "DELETE FROM settings WHERE key='rootbeer_health'" >/dev/null 2>&1
    log "already active and healthy (magiskd, tmpfs, DB, manager); ver=$ver shim=$([ -n "$SHIM" ] && echo yes || echo no)"
    ZYG_DB=$("$MAGISKTMP/magisk64" --sqlite \
      "SELECT value FROM settings WHERE key='zygisk'" 2>/dev/null \
      | sed -n 's/^value=//p' | head -n 1)
    if [ "$ZYG_DB" = 1 ]; then
      ZYG_STATE=$(zygisk_state)
    else
      ZYG_STATE=disabled
    fi
    log "zygisk runtime state: $ZYG_STATE (setting=${ZYG_DB:-unset} bridge=$(getprop ro.dalvik.vm.native.bridge 2>/dev/null))"
    res "sl_magisk=already_active ver=$ver"
    res "sl_magisk_zygisk=$ZYG_STATE"
    exit 0
  fi

  log "existing Magisk is not healthy; repairing it instead of trusting the stale daemon"
  for p in $(pgrep -x magiskd); do kill -9 "$p" 2>/dev/null; done
  sleep 1
fi

# From here on this is the full repair path: magiskd will be (re)started from
# freshly extracted binaries. Any older supervisor was stopped above.

# A failed earlier run can leave the magisk tmpfs mounted at /debug_ramdisk
# after its daemon is gone. The mount step below refuses to hide non-empty live
# content, so detach that dead tmpfs now. This never touches a running magiskd
# (the healthy branch above returned already).
if ! pgrep -x magiskd >/dev/null 2>&1 \
    && grep -q ' /debug_ramdisk tmpfs ' /proc/mounts 2>/dev/null; then
  log "detaching stale /debug_ramdisk tmpfs (no magiskd is running)"
  umount -l /debug_ramdisk 2>/dev/null \
    && log "stale tmpfs detached" \
    || log "WARNING: could not detach stale /debug_ramdisk tmpfs"
  rm -rf /debug_ramdisk/.magisk /debug_ramdisk/magisk64 /debug_ramdisk/magisk32 \
    /debug_ramdisk/magiskpolicy /debug_ramdisk/stub.apk /debug_ramdisk/su \
    /debug_ramdisk/magisk /debug_ramdisk/resetprop /debug_ramdisk/supolicy 2>/dev/null
fi

# The session may have skipped its /data/adb tmpfs fallback because a stale
# magiskd was still alive at that time. It has just been stopped above, so
# re-check writability now; otherwise the exact reported failure recurs at the
# first mkdir below. Mounting is non-persistent and the original contents come
# back on reboot.
if [ -d "$SECURE_DIR" ] \
    && ! ( : > "$SECURE_DIR/.rootbeer_write_probe" ) 2>/dev/null; then
  log "WARNING: $SECURE_DIR is not writable by uid 0; mounting a private tmpfs for this boot"
  mount -t tmpfs -o mode=0700,size=256m tmpfs "$SECURE_DIR" 2>/dev/null \
    && log "mounted private tmpfs on $SECURE_DIR (previous contents hidden until reboot)" \
    || log "WARNING: could not mount tmpfs on $SECURE_DIR"
else
  rm -f "$SECURE_DIR/.rootbeer_write_probe" 2>/dev/null
fi

# --- 3. extract magisk binaries from the APK into DATABIN --------------------
# The daemon (bootstages.rs setup_magisk_env) hard-requires DATABIN/busybox or
# it aborts post-fs-data into safe mode, so busybox is NOT optional.
rm -rf "$WORK"; mkdir -p "$WORK" || die extract "cannot mkdir $WORK"
# A clean headset has no /data/adb at all (created by a previous Magisk
# install, if ever). /data is 0771 system:system, so creating it needs
# CAP_DAC_OVERRIDE; report that explicitly instead of a bare mkdir failure.
# (The current exploit's fake cred carries full capabilities.)
if [ ! -d "$SECURE_DIR" ]; then
  mkdir -p "$SECURE_DIR" || die extract "cannot create $SECURE_DIR (missing CAP_DAC_OVERRIDE?)"
  chown 0:0 "$SECURE_DIR" 2>/dev/null || true
  chmod 0700 "$SECURE_DIR" 2>/dev/null || true
fi
mkdir -p "$DATABIN" || die extract "cannot mkdir $DATABIN"

extract() { # <zip entry> <dest name> <required 0|1>
  if unzip -o -j "$APK" "$1" -d "$WORK" >/dev/null 2>&1 && [ -f "$WORK/$(basename "$1")" ]; then
    cp -f "$WORK/$(basename "$1")" "$DATABIN/$2" && chmod 755 "$DATABIN/$2"
    log "extracted $2"
  elif [ "$3" = 1 ]; then
    die extract "missing required entry $1 in apk"
  else
    log "skip optional $2 (no $1)"
  fi
}

extract "$ARCH_DIR/libmagisk.so"       magisk64     1
extract "$ARCH_DIR/libmagiskboot.so"   magiskboot   1
extract "$ARCH_DIR/libmagiskinit.so"   magiskinit   1
extract "$ARCH_DIR/libmagiskpolicy.so" magiskpolicy 1
extract "$ARCH_DIR/libbusybox.so"      busybox      1
extract "lib/armeabi-v7a/libmagisk.so" magisk32     0   # for 32-bit su clients
extract "assets/stub.apk"              stub.apk     0
chmod 644 "$DATABIN/stub.apk" 2>/dev/null

# live_setup.sh:129 -- module installers source these from MAGISKBIN.
unzip -oj "$APK" 'assets/*.sh' -d "$DATABIN" >/dev/null 2>&1 \
  && log "extracted assets/*.sh into $DATABIN" \
  || log "WARNING: no assets/*.sh in apk; module installers may fail"

# live_setup.sh:130-132
mkdir -p "$SECURE_DIR/modules" "$SECURE_DIR/post-fs-data.d" "$SECURE_DIR/service.d" 2>/dev/null
res "sl_magisk_databin=ok"

# Clean anything an earlier run left behind before setting up a fresh tmpfs.
# The freshly extracted busybox is now available for namespace cleanup.
repair_system_ext_bin || log "WARNING: stale /system_ext/bin cleanup failed"
sweep_worker_leaks
teardown_debug_ramdisk_all || log "WARNING: stale /debug_ramdisk teardown incomplete"

# --- 4. stand up the magisk tmpfs at /debug_ramdisk --------------------------
# get_magisk_tmp() accepts ONLY /debug_ramdisk or /sbin, and live_setup.sh picks
# /debug_ramdisk on "Android Q+ without sbin" (its line 122-124), which is us.
#
# DEVIATION: live_setup.sh:77-79 force-unmounts /debug_ramdisk. We refuse
# instead. That is an emulator script; here, mounting a tmpfs over a NON-empty
# /debug_ramdisk hides live content for every process on the device.
dr_mounted=0; mounted_tmpfs_at "$MAGISKTMP" && dr_mounted=1
dr_any=0; mounted_at "$MAGISKTMP" && dr_any=1
dr_entries=$(ls -A "$MAGISKTMP" 2>/dev/null | tr '\n' ' ')
log "/debug_ramdisk: tmpfs_mounted=$dr_mounted mount=$dr_any entries=[$dr_entries]"
res "sl_magisk_debug_ramdisk=\"mounted=$dr_mounted entries=[$dr_entries]\""

if [ ! -e "$MAGISKTMP" ]; then
  die tmpfs "/debug_ramdisk does not exist and / is read-only; cannot create mountpoint"
fi

if [ "$dr_mounted" = 1 ]; then
  log "/debug_ramdisk tmpfs already mounted; reusing it"
else
  case "$dr_entries" in
    ""|".magisk "|".magisk") : ;;
    *) die tmpfs "/debug_ramdisk is non-empty ([$dr_entries]); refusing to mount over live content" ;;
  esac
  # A mount created under the shared root propagates to every peer namespace
  # (init, zygotes, apps, kernel threads). Put a bind mount on the mountpoint
  # and make that bind private first: the tmpfs mounted on top is then a child
  # of a private mount and never propagates. Bind propagation itself only
  # exposes the empty base directory until it is swept.
  if ! mounted_at "$MAGISKTMP"; then
    if "$BB" mount --bind "$MAGISKTMP" "$MAGISKTMP" 2>/dev/null; then
      log "created private-mountpoint bind at $MAGISKTMP"
    else
      die tmpfs "could not create bind mountpoint at $MAGISKTMP"
    fi
  fi
  if ! make_debug_ramdisk_private; then
    die tmpfs "could not make $MAGISKTMP mountpoint private"
  fi
  # Do not unmount the propagated copies of this empty bind in other
  # namespaces: unmount propagation from a shared peer root would also remove
  # this namespace's private mount. The empty bind leaks no Magisk content and
  # is explicitly ignored by debug_ramdisk_privacy_ok.
  if "$BB" mount -t tmpfs -o mode=0755 magisk "$MAGISKTMP" 2>/data/local/tmp/sl_mnt_err; then
    log "mounted private tmpfs at $MAGISKTMP"
  else
    die tmpfs "mount tmpfs at $MAGISKTMP failed: $(cat /data/local/tmp/sl_mnt_err 2>/dev/null)"
  fi
fi

# Make /debug_ramdisk private BEFORE any child mount exists so worker/module
# mounts never propagate to the init namespace or zygotes. The private bind
# below the tmpfs should already guarantee that; this is belt and braces.
if ! make_debug_ramdisk_private; then
  die tmpfs "could not make $MAGISKTMP private"
fi
if ! debug_ramdisk_privacy_ok; then
  log "privacy fail mountinfo: $(debug_ramdisk_mountinfo_line)"
  die tmpfs "$MAGISKTMP privacy check failed after private mount ($_dp_why)"
fi

# live_setup.sh:134-138 -- these four go on the tmpfs, not just in DATABIN.
# stub.apk is the one that used to be missing: preserve_stub_apk()
# (package.rs:444) reads $MAGISKTMP/stub.apk to populate `trusted_cert`, and
# post_fs_data() calls it first thing (bootstages.rs:113). magiskinit normally
# stages it in initramfs. Without it trusted_cert stays EMPTY, every manager
# check mismatches in check_orig() (package.rs:301) and calls uninstall_pkg() --
# the app deletes itself a few hundred ms after you open it, logged as
# "pkg: APK signature mismatch" in /cache/magisk.log. `check-signature` is on by
# default in release builds (native/src/core/Cargo.toml:11). preserve_stub_apk()
# then REMOVES the file, so this must be redone every boot.
for f in magisk64 magisk32 magiskpolicy stub.apk; do
  [ -f "$DATABIN/$f" ] || { log "skip $f (not extracted)"; continue; }
  cp -af "$DATABIN/$f" "$MAGISKTMP/$f" || die tmpfs "cannot place $f on tmpfs"
done
chmod 755 "$MAGISKTMP/magisk64" 2>/dev/null
chmod 644 "$MAGISKTMP/stub.apk" 2>/dev/null
ln -sf magisk64 "$MAGISKTMP/magisk" 2>/dev/null
MAGISK="$MAGISKTMP/magisk64"

# live_setup.sh:143-145 -- applet symlinks. `su` is the one apps invoke.
ln -sf ./magisk64    "$MAGISKTMP/su"        2>/dev/null
ln -sf ./magisk64    "$MAGISKTMP/resetprop" 2>/dev/null
ln -sf ./magiskpolicy "$MAGISKTMP/supolicy" 2>/dev/null

# live_setup.sh:147-151. worker is its own PRIVATE tmpfs -- it is the workdir
# module mounts are staged in, and it must not propagate to other namespaces.
mkdir -p "$INTLROOT/device" 2>/dev/null || die tmpfs "cannot create $INTLROOT layout"
fresh_worker_tmpfs || log "WARNING: worker tmpfs setup failed"
# The daemon only reads RECOVERYMODE from this; write it fresh so nothing stale
# is inherited. live_setup.sh just touches it.
{ echo "KEEPVERITY=true"; echo "KEEPFORCEENCRYPT=true"; echo "RECOVERYMODE=false"; } > "$INTLROOT/config"

export MAGISKTMP
# live_setup.sh:154 -- finds/creates the preinit device used for sepolicy rules.
MAKEDEV=1 "$MAGISK" --preinit-device >/data/local/tmp/sl_preinit_out 2>&1 \
  && log "preinit-device: $(cat /data/local/tmp/sl_preinit_out 2>/dev/null)" \
  || log "WARNING: --preinit-device failed: $(head -c 160 /data/local/tmp/sl_preinit_out 2>/dev/null)"
res "sl_magisk_tmpfs=ok"

# --- 6. SELinux: install the magisk domain into the LIVE policy --------------
# live_setup.sh:156-169. This is what creates the `magisk` SELinux domain that
# MagiskSU needs to hand root to other apps. Without it, su for apps only works
# while SELinux is permissive -- which is the state our exploit happens to leave
# behind, but leaning on that is not the same as Magisk working.
RULESCMD=""
rule="$INTLROOT/preinit/sepolicy.rule"
[ -f "$rule" ] && RULESCMD="--apply $rule"
if [ -d /sys/fs/selinux ]; then
  if [ -f /vendor/etc/selinux/precompiled_sepolicy ]; then
    "$DATABIN/magiskpolicy" --load /vendor/etc/selinux/precompiled_sepolicy --live --magisk $RULESCMD \
      >/data/local/tmp/sl_pol_out 2>&1
  elif [ -f /sepolicy ]; then
    "$DATABIN/magiskpolicy" --load /sepolicy --live --magisk $RULESCMD >/data/local/tmp/sl_pol_out 2>&1
  else
    "$DATABIN/magiskpolicy" --live --magisk $RULESCMD >/data/local/tmp/sl_pol_out 2>&1
  fi
  if [ $? = 0 ]; then
    log "magiskpolicy --live --magisk applied"
    res "sl_magisk_sepolicy=ok"
  else
    log "WARNING: magiskpolicy failed: $(head -c 200 /data/local/tmp/sl_pol_out 2>/dev/null)"
    res "sl_magisk_sepolicy=fail"
  fi
fi
# Loading the live policy must not flip the kernel out of permissive mode.
# The exploit leaves selinux_state initialized and enforcing=0 on purpose.
enf_after_pol=$(cat /sys/fs/selinux/enforce 2>/dev/null || echo "?")
if [ "$enf_after_pol" != "0" ]; then
  log "WARNING: SELinux enforce=$enf_after_pol after magiskpolicy; restoring permissive"
  setenforce 0 2>/dev/null || echo 0 > /sys/fs/selinux/enforce 2>/dev/null || true
  enf_after_pol=$(cat /sys/fs/selinux/enforce 2>/dev/null || echo "?")
fi
log "SELinux after sepolicy load: getenforce=$(getenforce 2>/dev/null) enforce=$enf_after_pol"
res "sl_magisk_selinux_after_policy=$enf_after_pol"

# --- 7. drive the boot stages ------------------------------------------------
# live_setup.sh:74-82,171-177. Stopping zygote first is what makes Zygisk apply
# to every app process; without it Zygisk cannot touch anything already running.
# `start` is trapped so a failure or a payload timeout cannot leave the headset
# with no framework. (A SIGKILL would still skip the trap -- if this payload is
# enabled, give it room via IONSTACK_PAYLOAD_TIMEOUT.)
if [ "$RESTART_ZYGOTE" = 1 ]; then
  log "stopping framework (SL_RESTART_ZYGOTE=1)"
  trap 'start 2>/dev/null; trap - EXIT INT TERM' EXIT INT TERM
  "$MAGISK" --stop 2>/dev/null
  stop
  setprop sys.boot_completed 0
  res "sl_magisk_zygote_restart=1"
else
  log "NOT restarting the framework; Zygisk will not inject already-running procs"
  log "  (set SL_RESTART_ZYGOTE=1 for the full live_setup.sh behaviour)"
  res "sl_magisk_zygote_restart=0"
fi

# The fake cred carries full capabilities, so this workaround is
# no longer strictly required. Keep pre-creating the traversable partition
# roots anyway: Magisk's module mount creates worker dirs with mode 000 and
# clones SELinux labels, and an older capability-limited plant (no
# CAP_DAC_OVERRIDE / CAP_MAC_ADMIN) would otherwise die with EACCES and
# silently stop every module/Zygisk. The LD_PRELOAD shim ignores any EPERM.
prepare_intlroot_worker
res "sl_magisk_worker=ready"

# Zygisk is native-bridge based. Magisk normally enables it from the boot
# image, where magiskinit seeds ro.dalvik.vm.native.bridge before Android's
# property service starts. We root an already-booted system, so that property
# cannot be made permanent here. Honour an explicit Zygisk toggle from the
# Magisk database (default is off) and otherwise leave it alone -- do not
# force a zygote restart on every root session just because a Zygisk module
# happens to be installed.
#
# `magisk --sqlite` is a request to magiskd, so the daemon has to exist before
# these settings can be read (on a clean device this request is also what
# creates and initialises magisk.db). Start it now, exactly as the real boot
# sequence would; --post-fs-data below then just drives the boot stages on the
# already-running daemon.
if ! pgrep -x magiskd >/dev/null 2>&1; then
  log "starting magiskd early so settings apply before post-fs-data"
  "$MAGISK" --daemon </dev/null >/dev/null 2>&1 &
  wait_magiskd || log "WARNING: magiskd did not start early"
fi

ZYG_WANT=$("$MAGISK" --sqlite "SELECT value FROM settings WHERE key='zygisk'" 2>/dev/null | sed -n 's/^value=//p' | head -n 1)
if [ "$FIX_MODE" = 1 ]; then
  if "$MAGISK" --sqlite "INSERT OR REPLACE INTO settings(key,value) VALUES('zygisk',1)" >/dev/null 2>&1; then
    ZYG_WANT=1
    log "zygisk fix: enabled Zygisk in Magisk settings"
  else
    die zygisk_db "could not enable zygisk in Magisk settings"
  fi
fi
log "zygisk setting before post-fs-data: ${ZYG_WANT:-<unset>}"
if [ "$ZYG_WANT" = 1 ]; then
  "$MAGISK" --sqlite "INSERT OR REPLACE INTO settings(key,value) VALUES('zygisk',1)" >/dev/null 2>&1 \
    && log "zygisk enabled (explicitly enabled in Magisk)" \
    || log "WARNING: could not enable zygisk"
elif [ -z "$ZYG_WANT" ]; then
  "$MAGISK" --sqlite "INSERT OR REPLACE INTO settings(key,value) VALUES('zygisk',0)" >/dev/null 2>&1 || true
  log "zygisk left disabled (fresh install default)"
else
  log "zygisk left disabled (not enabled in Magisk)"
fi

# Runtime-only Magisk has no boot image to recover; a stale bootloop counter
# left by an earlier daemon would otherwise push it into safe mode.
"$MAGISK" --sqlite "INSERT OR REPLACE INTO settings(key,value) VALUES('bootloop',0)" >/dev/null 2>&1 || true

# Install/update the full manager now that magiskd is up and su can reach the
# package service, but still before the boot stages run their manager checks.
ensure_manager
MANAGER_RC=$?

log "post-fs-data ..."
stage_begin
make_debug_ramdisk_private || log "WARNING: could not make $MAGISKTMP private before post-fs-data"
repair_system_ext_bin || log "WARNING: /system_ext/bin repair before post-fs-data failed"
restage_stub_apk
fresh_worker_tmpfs || log "WARNING: worker tmpfs setup failed before post-fs-data"
"$MAGISK" --post-fs-data 2>/data/local/tmp/sl_pfd_err
repair_system_ext_bin || log "WARNING: /system_ext/bin repair after post-fs-data failed"
cleanup_runtime_mounts
sweep_worker_leaks
stage_end
if ! wait_magiskd; then
  # One retry. A stale /debug_ramdisk or a module that aborted the first pass
  # can leave the daemon dead even though the binaries and DB are fine. Keep
  # the .magisk layout (device/config/preinit) and rebuild only the worker.
  log "magiskd not running after first post-fs-data; retrying once"
  sleep 1
  stage_begin
  make_debug_ramdisk_private || true
  repair_system_ext_bin || true
  restage_stub_apk
  fresh_worker_tmpfs || log "WARNING: worker tmpfs setup failed before post-fs-data retry"
  "$MAGISK" --post-fs-data 2>>/data/local/tmp/sl_pfd_err
  repair_system_ext_bin || log "WARNING: /system_ext/bin repair after post-fs-data retry failed"
  cleanup_runtime_mounts
  sweep_worker_leaks
  stage_end
fi
if ! wait_magiskd; then
  die daemon "magiskd not running after --post-fs-data: $(head -c 200 /data/local/tmp/sl_pfd_err 2>/dev/null)"
fi
ver=$("$MAGISK" -c 2>/dev/null || echo "?")
log "magiskd up; ver=$ver"
res "sl_magisk_daemon=up ver=$ver"

# If magiskd was not ready before post-fs-data, the manager install above fell
# back to direct pm and failed from kernel domain. Retry now that magiskd is up.
if [ "$MANAGER_RC" != 0 ]; then
  log "retrying manager install after post-fs-data"
  ensure_manager || true
fi

# The injected CLI is what lets the manager resolve `magisk -v`/`--path`, and
# keeps it from reporting /system/bin/su as a foreign su binary. session.sh
# injects /system/bin/magisk into its in-memory /system/bin mirror right after
# this payload returns, so on a fresh flow it is expected not to be visible in
# this namespace yet.
if [ -e /system/bin/magisk ]; then
  log "magisk CLI already visible at /system/bin/magisk"
else
  log "magisk CLI not visible in this namespace yet; session.sh injects the /system/bin mirror next"
fi
if [ "$ZYG_WANT" = 1 ]; then
  if [ -e /system/lib64/libzygisk.so ] || [ -e /system/lib/libzygisk.so ]; then
    log "zygisk loader injected into /system/lib*"
    res "sl_magisk_zygisk_lib=visible"
  else
    log "WARNING: libzygisk.so not visible after post-fs-data"
    res "sl_magisk_zygisk_lib=missing"
  fi
else
  res "sl_magisk_zygisk_lib=disabled"
fi

# Magisk's restorecon() deliberately chmods magisk.db to 0000, so magiskd can
# end up holding a read-only DB handle: SELECTs work but Superuser
# grants/removals silently fail to persist. `magisk --sqlite` still exits 0
# when SQLite rejects a write, so verify a real write by reading the sentinel
# back and restart the daemon once if the handle is read-only.
if db_write_probe "$MAGISK"; then
  log "magisk.db writable"
else
  log "WARNING: magisk.db write did not persist; restarting magiskd with a writable DB handle"
  stage_begin
  for p in $(pgrep -x magiskd); do kill -9 "$p" 2>/dev/null; done
  sleep 1
  make_debug_ramdisk_private || true
  repair_system_ext_bin || log "WARNING: /system_ext/bin repair before dbprobe restart failed"
  restage_stub_apk
  chmod 600 "$SECURE_DIR/magisk.db" 2>/dev/null
  fresh_worker_tmpfs || log "WARNING: worker tmpfs setup failed before dbprobe restart"
  "$MAGISK" --daemon </dev/null >/dev/null 2>&1 &
  wait_magiskd || log "WARNING: magiskd did not start for dbprobe restart"
  if [ "$ZYG_WANT" = 1 ]; then
    "$MAGISK" --sqlite "INSERT OR REPLACE INTO settings(key,value) VALUES('zygisk',1)" >/dev/null 2>&1
  else
    "$MAGISK" --sqlite "INSERT OR REPLACE INTO settings(key,value) VALUES('zygisk',0)" >/dev/null 2>&1
  fi
  "$MAGISK" --post-fs-data 2>>/data/local/tmp/sl_pfd_err
  repair_system_ext_bin || log "WARNING: /system_ext/bin repair after dbprobe restart failed"
  cleanup_runtime_mounts
  sweep_worker_leaks
  debug_ramdisk_privacy_ok || log "WARNING: /debug_ramdisk privacy check failed after dbprobe restart ($_dp_why)"
  stage_end
  chmod 600 "$SECURE_DIR/magisk.db" 2>/dev/null
  if db_write_probe "$MAGISK"; then
    log "magisk.db writable after restart"
  else
    log "WARNING: magisk.db still not writable after restart"
  fi
fi

# Keep adb-shell su working without a prompt so the host can verify root.
# Applications still follow the seeded Magisk policy (the manager is allowed).
"$MAGISK" --sqlite "INSERT OR REPLACE INTO policies(uid,policy,until,logging,notification) VALUES(2000,2,0,0,0)" >/dev/null 2>&1 \
  && log "seeded adb-shell su policy" \
  || log "WARNING: could not seed adb-shell su policy"

# This LPE/tmpfs Magisk runs magiskd in a mount namespace that does not match
# the per-app namespaces Android's zygote creates, so the default "requester"
# mode fails every app su with setns: EPERM.  Magisk's Global mode is the
# correct choice here (and the app's su still runs as the requested uid).
"$MAGISK" --sqlite "INSERT OR REPLACE INTO settings(key,value) VALUES('mnt_ns',0)" >/dev/null 2>&1

if [ "$RESTART_ZYGOTE" = 1 ]; then
  log "starting framework"
  start
  trap - EXIT INT TERM
fi

log "service ..."
"$MAGISK" --service 2>/dev/null || log "WARNING: --service returned nonzero"
# live_setup.sh:176 -- let a restarted framework's zygote come up before
# boot-complete resets its props. The default runtime flow leaves the running
# zygote alone (SL_RESTART_ZYGOTE=0), so no wait is needed.
if [ "$RESTART_ZYGOTE" = 1 ]; then
  sleep 2
fi
log "boot-complete ..."
"$MAGISK" --boot-complete 2>/dev/null || log "WARNING: --boot-complete returned nonzero"

# boot_complete() keeps the native-bridge property set on Quest builds (the
# per-trust partition zygotes spawn lazily), but a zygote that is already
# running was exec'd before this session set it. Re-arm the property for the
# next zygote and report whether a one-time reload is still needed. The app
# performs that reload after root and the mirror are verified; it is not a
# user-facing soft-reboot option.
ZYG_LIB=""
ZYG_STATE=idle
if [ "$ZYG_WANT" = 1 ]; then
  if [ -e /system/lib64/libzygisk.so ]; then
    ZYG_LIB=/system/lib64/libzygisk.so
  elif [ -e /system/lib/libzygisk.so ]; then
    ZYG_LIB=/system/lib/libzygisk.so
  fi
fi
if [ -n "$ZYG_LIB" ]; then
  "$MAGISK" --zygote-restart >/dev/null 2>&1 \
    && log "zygisk property armed for the next zygote ($ZYG_LIB)" \
    || log "WARNING: --zygote-restart failed"
  ZYG_STATE=$(zygisk_state)
  case "$ZYG_STATE" in
    active)
      log "zygisk already active in the running zygote"
      res "sl_magisk_zygisk=active lib=$ZYG_LIB"
      ;;
    armed)
      log "zygisk armed; one zygote reload is needed to load $ZYG_LIB"
      res "sl_magisk_zygisk=armed lib=$ZYG_LIB"
      ;;
    *)
      log "WARNING: zygisk property not visible after --zygote-restart"
      res "sl_magisk_zygisk=stale lib=$ZYG_LIB"
      ;;
  esac
elif [ "$ZYG_WANT" = 1 ]; then
  "$MAGISK" --sqlite "INSERT OR REPLACE INTO settings(key,value) VALUES('zygisk',0)" >/dev/null 2>&1
  log "WARNING: zygisk loader missing; leaving zygisk disabled"
  res "sl_magisk_zygisk=unavailable"
else
  log "zygisk disabled"
  res "sl_magisk_zygisk=disabled"
fi

# A daemon can die while --service/--boot-complete run modules. The session
# already has the uid-0 fallback, but a dead Magisk must not be reported as up
# and then disappear the first time the user opens a root app.
if ! wait_magiskd; then
  log "magiskd died after the boot stages; restarting it once"
  "$MAGISK" --daemon </dev/null >/dev/null 2>&1 &
  wait_magiskd || true
fi
if pgrep -x magiskd >/dev/null 2>&1; then
  daemon_state=up
else
  daemon_state=down
  res "sl_magisk_daemon=down"
fi

# Final mount health: no /system_ext/bin overlay may remain, no worker/module
# mounts may leak after the boot stages, and /debug_ramdisk must stay private
# for a running magiskd.
make_debug_ramdisk_private || log "WARNING: could not make $MAGISKTMP private at end of session"
repair_system_ext_bin || log "WARNING: final /system_ext/bin repair failed"
cleanup_runtime_mounts
sweep_worker_leaks
debug_ramdisk_privacy_ok || log "WARNING: final /debug_ramdisk privacy check failed ($_dp_why)"

# --- 8. summary --------------------------------------------------------------
mods=$(ls -1 "$SECURE_DIR/modules" 2>/dev/null | wc -l 2>/dev/null || echo 0)
mgr=$(pm_run path "$PKG" >/dev/null 2>&1 && echo installed || echo MISSING)
log "done. daemon=$daemon_state ver=$ver modules=$mods manager=$mgr"
case "$ZYG_STATE" in
  armed)
    log "NOTE: Zygisk is armed; the app reloads zygote once after this session to load it"
    ;;
  active)
    log "NOTE: Zygisk is already active in the running zygote"
    ;;
esac
res "sl_magisk=ok ver=$ver modules=$mods manager=$mgr daemon=$daemon_state"
rm -rf "$WORK"

# --- 9. cleanup temp files ---------------------------------------------------
log "cleaning up temp files ..."
rm -f /data/local/tmp/sl_pm_out \
      /data/local/tmp/sl_mnt_err \
      /data/local/tmp/sl_preinit_out \
      /data/local/tmp/sl_pol_out \
      /data/local/tmp/sl_pfd_err \
      /data/local/tmp/sl_result \
      /data/local/tmp/sp_mnt_err \
      /data/local/tmp/ba_mnt_err \
      /data/local/tmp/stager.log \
      /data/local/tmp/stager.err \
      /data/local/tmp/out_cfg.spec \
      /data/local/tmp/out_inject.spec \
      /data/local/tmp/out_libas.spec \
      /data/local/tmp/out_inject_revert.spec \
      /data/local/tmp/ba_mnt_err \
      /data/local/tmp/run.log
rm -f /data/local/tmp/kugel.log \
      /data/local/tmp/kugel.log.prev \
      /data/local/tmp/kugel_q2 \
      /data/local/tmp/ks.log \
      /data/local/tmp/ks_q2.log \
      /data/local/tmp/vec_monitor.log \
      /data/local/tmp/vec_monitor.done
rm -f /data/local/tmp/eh_pm_out \
      /data/local/tmp/eh_mnt_err \
      /data/local/tmp/eh_preinit_out \
      /data/local/tmp/eh_pol_out \
      /data/local/tmp/eh_pfd_err
exit 0
