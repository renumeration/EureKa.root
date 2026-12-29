#!/system/bin/sh
# One-shot root session for the Quest 3 local privilege escalation.
#
# What this does, in order:
#   1. writes its log through files the host one-click pre-created as the
#      shell user, so logging never depends on any capability set
#   2. starts and verifies the uid-0 fallback daemon FIRST, so root exists even
#      if every later Magisk step fails (or if adbd restarts during the run)
#   3. bootstraps /data/adb when a clean device has none
#   4. runs the HorizonX Magisk payload (runtime-only: /data + tmpfs) and
#      re-verifies that SELinux stays permissive afterwards
#   5. builds an in-memory bind-mount mirror of /system/bin on a tmpfs and
#      binds the *exact magisk64 inode* in as `su`, so the daemon's is_client()
#      check accepts app UIDs
#   6. verifies su from init, zygote and a real app UID
#
# It NEVER writes to /system, /system_ext, /vendor, /product, /odm or any
# block device. The only /system/bin change is a non-persistent bind mount that
# disappears on umount/reboot. The payload itself aborts if a system partition
# is not read-only.
set -u

# /data/local/tmp is 0771 shell:shell.  The host one-click pre-creates the log
# files as the shell user with mode 0666, so logging never depends on the root
# process's capability set or filesystem ownership. Only fall back to the
# fixdir shim if the host-side preparation was skipped.
LOG=/data/local/tmp/session.log
if [ ! -w "$LOG" ]; then
  /data/local/tmp/fixdir /data/local/tmp 0777 >/dev/null 2>&1 || true
  [ -w "$LOG" ] || LOG=/debug_ramdisk/rootbeer_session.log
fi
exec >"$LOG" 2>&1
echo "===== session $(date) ====="
id
grep -E -e '^Uid' -e '^Cap' /proc/self/status
echo "enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null)"

# The runtime exploit installs a fake cred with CAP_FULL, so the usual
# root bits are present. Keep this diagnostic for the fallback case where fewer
# capabilities land: Magisk can still be bootstrapped through the /data owner.
CAPS=$(grep '^CapEff:' /proc/self/status 2>/dev/null | awk '{print $2}')
echo "capeff=$CAPS"
if [ -n "$CAPS" ] && [ $((0x$CAPS & 0x2)) -eq 0 ]; then
  echo "CAPS_LIMITED: CapEff=$CAPS has no CAP_DAC_OVERRIDE;" \
       "using CAP_SETUID for /data"
fi

# The exploit's process launch keeps this session in u:r:kernel:s0. servicemanager
# cached enforcing=1 at boot and was never notified when the exploit flipped
# the kernel flag by a memory write, so it still refuses package-service and
# activity-service lookups (pm/am) from kernel domain even though getenforce
# reports Permissive. Magisk's su re-enters in u:r:magisk:s0, where those
# services are allowed. Use it for pm/am once magiskd is reachable; callers
# pass only fixed, space-free package names and flags.
SU_SVC_BIN=
SU_SVC_OK=unknown
su_svc_ready() {
  if [ "$SU_SVC_OK" = unknown ]; then
    SU_SVC_OK=no
    for c in /debug_ramdisk/su /system/bin/su; do
      if [ -x "$c" ] && timeout -k 2 8 "$c" -c 'id -u' 2>/dev/null | grep -qx 0; then
        SU_SVC_BIN=$c
        SU_SVC_OK=yes
        break
      fi
    done
  fi
  [ "$SU_SVC_OK" = yes ]
}
pm() {
  if su_svc_ready; then
    timeout -k 2 120 "$SU_SVC_BIN" -c "pm $*"
  else
    /system/bin/pm "$@"
  fi
}
am() {
  if su_svc_ready; then
    timeout -k 2 30 "$SU_SVC_BIN" -c "am $*"
  else
    /system/bin/am "$@"
  fi
}

# --- mount helpers -----------------------------------------------------------
# /data/adb/magisk/busybox is extracted by the Magisk payload. Before a fresh
# payload it exists only if an earlier runtime install left it behind; every
# helper that needs BusyBox falls back safely when it is absent.
BB=/data/adb/magisk/busybox
MAGISKTMP=/debug_ramdisk
INTLROOT="$MAGISKTMP/.magisk"
BRIDGE_DIR=/system/bin/.hx

mounted_at() {
  awk -v m="$1" '$2 == m { f=1 } END { exit !f }' /proc/mounts 2>/dev/null
}

mounted_tmpfs_at() {
  awk -v m="$1" '$2 == m && $3 == "tmpfs" { f=1 } END { exit !f }' /proc/mounts 2>/dev/null
}

# BusyBox awk is the known-good implementation on this build; fall back to
# the system awk only before the payload has extracted BusyBox.
bb_awk() {
  if [ -x "$BB" ]; then
    "$BB" awk "$@"
  else
    awk "$@"
  fi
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
  awk -v m=/system_ext/bin '$2 == m { f=1 } END { exit !f }' "$1" 2>/dev/null
}

system_ext_bin_real() {
  mounted_at /system_ext/bin && return 1
  se_ext=$(stat -c '%d' /system_ext 2>/dev/null)
  se_bin=$(stat -c '%d' /system_ext/bin 2>/dev/null)
  [ -n "$se_ext" ] && [ "$se_ext" = "$se_bin" ] || return 1
  [ -f /system_ext/bin/parfait ] || return 1
  [ -f /system_ext/bin/settingsserver ] || return 1
  for se_n in su magisk magiskpolicy resetprop supolicy; do
    { [ -e "/system_ext/bin/$se_n" ] || [ -L "/system_ext/bin/$se_n" ]; } && return 1
  done
  return 0
}

# Kernel-thread namespace (pid 2/10) is distinct from this session's init
# namespace; it still receives mount propagation and must be checked too.
init_ns_pid() {
  ns_self=$(readlink /proc/self/ns/mnt 2>/dev/null)
  for ns_p in 2 10 1; do
    [ -e "/proc/$ns_p/ns/mnt" ] || continue
    ns_v=$(readlink "/proc/$ns_p/ns/mnt" 2>/dev/null)
    [ -n "$ns_v" ] && [ "$ns_v" != "$ns_self" ] || continue
    echo "$ns_p"
    return 0
  done
  return 1
}

# Only ever change propagation on a real mountpoint; making a plain directory
# private would alter the shared root mount and stop /system/bin propagation.
make_debug_ramdisk_private() {
  [ -x "$BB" ] || return 1
  mounted_at "$MAGISKTMP" || return 1
  "$BB" mount --make-private "$MAGISKTMP" 2>/dev/null
}

# Magisk's inject_magisk_bins()/commit_tmpfs() can leave a tmpfs overlay on
# /system_ext/bin; it shadows the real ext4 directory and carries su links.
# Remove every propagated copy across all mount namespaces and verify the real
# directory (no su, parfait/settingsserver present) in this namespace, the
# kernel-thread namespace and every zygote namespace.
repair_system_ext_bin() {
  if [ ! -x "$BB" ]; then
    if system_ext_overlay_in /proc/self/mounts; then
      umount -l /system_ext/bin 2>/dev/null \
        && echo "[session] removed /system_ext/bin overlay in current namespace"
    fi
    if system_ext_bin_real; then
      return 0
    fi
    echo "[session] WARNING: /system_ext/bin overlay or unexpected contents (busybox unavailable for cross-namespace repair)"
    return 1
  fi
  _rs_had=0
  _rs_i=0
  while [ "$_rs_i" -lt 4 ] && system_ext_overlay_in /proc/self/mounts; do
    _rs_had=1
    "$BB" umount -l /system_ext/bin 2>/dev/null || break
    _rs_i=$((_rs_i + 1))
  done
  if system_ext_overlay_in /proc/self/mounts; then
    echo "[session] WARNING: /system_ext/bin overlay still mounted in current namespace"
    return 1
  fi
  _rs_rounds=0
  while [ "$_rs_rounds" -lt 4 ]; do
    _rs_files=$("$BB" awk -v m=/system_ext/bin '$2 == m { print FILENAME }' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
    [ -n "$_rs_files" ] || break
    _rs_moved=0
    _rs_seen=" "
    for _rs_f in $_rs_files; do
      [ -r "$_rs_f" ] || continue
      system_ext_overlay_in "$_rs_f" || continue
      _rs_p=${_rs_f#/proc/}; _rs_p=${_rs_p%/mounts}
      case "$_rs_p" in ''|*[!0-9]*) continue ;; esac
      _rs_ns=$(readlink "/proc/$_rs_p/ns/mnt" 2>/dev/null) || continue
      case "$_rs_seen" in *" $_rs_ns "*) continue ;; esac
      _rs_seen="$_rs_seen$_rs_ns "
      if "$BB" nsenter -t "$_rs_p" -m -- "$BB" umount -l /system_ext/bin 2>/dev/null; then
        _rs_had=1
        _rs_moved=1
      fi
    done
    [ "$_rs_moved" = 1 ] || break
    _rs_rounds=$((_rs_rounds + 1))
  done
  _rs_files=$("$BB" awk -v m=/system_ext/bin '$2 == m { print FILENAME }' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
  if [ -n "$_rs_files" ]; then
    _rs_cnt=0
    _rs_seen=" "
    for _rs_f in $_rs_files; do
      _rs_p=${_rs_f#/proc/}; _rs_p=${_rs_p%/mounts}
      case "$_rs_p" in ''|*[!0-9]*) continue ;; esac
      _rs_ns=$(readlink "/proc/$_rs_p/ns/mnt" 2>/dev/null) || _rs_ns="pid:$_rs_p"
      case "$_rs_seen" in *" $_rs_ns "*) continue ;; esac
      _rs_seen="$_rs_seen$_rs_ns "
      _rs_cnt=$((_rs_cnt + 1))
    done
    echo "[session] WARNING: /system_ext/bin overlay remains in $_rs_cnt mount namespace(s)"
    return 1
  fi
  if ! system_ext_bin_real; then
    echo "[session] WARNING: /system_ext/bin does not look like the real system directory"
    return 1
  fi
  _rs_ip=$(init_ns_pid)
  if [ -n "$_rs_ip" ] && [ -d "/proc/$_rs_ip/root/system_ext/bin" ]; then
    [ -f "/proc/$_rs_ip/root/system_ext/bin/parfait" ] \
      || { echo "[session] WARNING: /system_ext/bin/parfait missing in pid $_rs_ip namespace"; return 1; }
    [ -f "/proc/$_rs_ip/root/system_ext/bin/settingsserver" ] \
      || { echo "[session] WARNING: /system_ext/bin/settingsserver missing in pid $_rs_ip namespace"; return 1; }
    if [ -e "/proc/$_rs_ip/root/system_ext/bin/su" ] || [ -L "/proc/$_rs_ip/root/system_ext/bin/su" ]; then
      echo "[session] WARNING: /system_ext/bin/su visible in pid $_rs_ip namespace"
      return 1
    fi
  fi
  for _rs_z in $(pidof zygote64 zygote 2>/dev/null); do
    [ -d "/proc/$_rs_z/root/system_ext/bin" ] || continue
    [ -f "/proc/$_rs_z/root/system_ext/bin/parfait" ] \
      || { echo "[session] WARNING: /system_ext/bin/parfait missing in zygote $_rs_z namespace"; return 1; }
    [ -f "/proc/$_rs_z/root/system_ext/bin/settingsserver" ] \
      || { echo "[session] WARNING: /system_ext/bin/settingsserver missing in zygote $_rs_z namespace"; return 1; }
    if [ -e "/proc/$_rs_z/root/system_ext/bin/su" ] || [ -L "/proc/$_rs_z/root/system_ext/bin/su" ]; then
      echo "[session] WARNING: /system_ext/bin/su visible in zygote $_rs_z namespace"
      return 1
    fi
  done
  if [ "$_rs_had" = 1 ]; then
    echo "[session] removed stale /system_ext/bin overlay; real ext4 directory restored"
  fi
  return 0
}

sweep_worker_here() {
  if [ ! -x "$BB" ]; then
    for _sw_m in "$INTLROOT/worker" "$INTLROOT/modules"; do
      while mounted_at "$_sw_m"; do
        umount -l "$_sw_m" 2>/dev/null || break
      done
    done
    return 0
  fi
  _sw_prefix="$INTLROOT/worker"
  _sw_found=0
  _sw_n=0
  while [ "$_sw_n" -lt 64 ]; do
    _sw_mp=$("$BB" awk -v p="$_sw_prefix" '
      $5 == p || index($5, p "/") == 1 {
        if (length($5) > max) { max = length($5); line = $5 }
      }
      END { if (line != "") print line }
    ' /proc/self/mountinfo 2>/dev/null)
    [ -n "$_sw_mp" ] || break
    "$BB" umount -l "$_sw_mp" 2>/dev/null || break
    _sw_found=$((_sw_found + 1))
    _sw_n=$((_sw_n + 1))
  done
  [ "$_sw_found" -gt 0 ] && echo "[session] removed $_sw_found leaked worker mount(s) in current namespace"
  return 0
}

cleanup_stale_magisk_dirs() {
  for _cd_d in "$INTLROOT/proptarget" "$INTLROOT/propw"; do
    [ -e "$_cd_d" ] || [ -L "$_cd_d" ] || continue
    if mounted_at "$_cd_d"; then
      echo "[session] WARNING: unexpected mountpoint $_cd_d left in place"
    elif rm -rf "$_cd_d" 2>/dev/null; then
      echo "[session] removed leftover $_cd_d"
    fi
  done
  return 0
}

# Sweep worker/module mounts from every mount namespace (init/global, zygotes
# and app namespaces that inherited a leaked copy). Only BusyBox nsenter can
# target another namespace; without it the payload's own cleanup handles it.
sweep_worker_leaks() {
  sweep_worker_here
  if [ ! -x "$BB" ]; then
    cleanup_stale_magisk_dirs
    return 0
  fi
  _wl_prefix="$INTLROOT/worker"
  _wl_total=0
  _wl_rounds=0
  while [ "$_wl_rounds" -lt 6 ]; do
    _wl_files=$("$BB" awk -v p="$_wl_prefix" '
      $2 == p || index($2, p "/") == 1 { print FILENAME }
    ' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
    [ -n "$_wl_files" ] || break
    _wl_moved=0
    _wl_seen=" "
    for _wl_f in $_wl_files; do
      [ -r "$_wl_f" ] || continue
      _wl_p=${_wl_f#/proc/}; _wl_p=${_wl_p%/mounts}
      case "$_wl_p" in ''|*[!0-9]*) continue ;; esac
      _wl_ns=$(readlink "/proc/$_wl_p/ns/mnt" 2>/dev/null) || continue
      case "$_wl_seen" in *" $_wl_ns "*) continue ;; esac
      _wl_seen="$_wl_seen$_wl_ns "
      _wl_mp=$("$BB" awk -v p="$_wl_prefix" '
        $5 == p || index($5, p "/") == 1 {
          if (length($5) > max) { max = length($5); line = $5 }
        }
        END { if (line != "") print line }
      ' "/proc/$_wl_p/mountinfo" 2>/dev/null)
      [ -n "$_wl_mp" ] || continue
      if "$BB" nsenter -t "$_wl_p" -m -- "$BB" umount -l "$_wl_mp" 2>/dev/null; then
        _wl_total=$((_wl_total + 1))
        _wl_moved=1
      fi
    done
    [ "$_wl_moved" = 1 ] || break
    _wl_rounds=$((_wl_rounds + 1))
  done
  [ "$_wl_total" -gt 0 ] && echo "[session] removed $_wl_total leaked worker mount(s) from other namespaces"
  cleanup_stale_magisk_dirs
  return 0
}

# Print the major:minor device of the topmost Magisk tmpfs at $MAGISKTMP in
# this namespace, but only when it is a private root tmpfs named "magisk".
# The topmost mount is the one that has no child mount at the same mountpoint
# in the parent chain; mount IDs are not monotonic with stacking order.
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
  _slt_dev=$(magisk_tmpfs_dev)
  bb_awk -v m="$MAGISKTMP" -v wantdev="$_slt_dev" '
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

# Sweep real leaks (shared/unexpected tmpfs at /debug_ramdisk or any mount
# beneath it) out of every other mount namespace. Propagated empty bind copies
# of the base directory and the intentional private root tmpfs bind in a
# zygote/app namespace are harmless and left alone. Unmounting a /debug_ramdisk
# mount in a peer namespace can propagate to our own mount, so this must only
# run when this namespace has no /debug_ramdisk mount that must survive.
sweep_debug_ramdisk_copies() {
  [ -x "$BB" ] || return 1
  _sdc_self=$(readlink /proc/self/ns/mnt 2>/dev/null) || return 1
  _sdc_total=0
  _sdc_left_ns=0
  _sdc_rounds=0
  while [ "$_sdc_rounds" -lt 16 ]; do
    _sdc_files=$("$BB" awk -v m="$MAGISKTMP" '
      $2 == m || index($2, m "/") == 1 { print FILENAME }
    ' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
    [ -n "$_sdc_files" ] || break
    _sdc_moved=0
    _sdc_done_ns=" "
    for _sdc_f in $_sdc_files; do
      [ -r "$_sdc_f" ] || continue
      _sdc_p=${_sdc_f#/proc/}; _sdc_p=${_sdc_p%/mounts}
      case "$_sdc_p" in ''|*[!0-9]*) continue ;; esac
      _sdc_ns=$(readlink "/proc/$_sdc_p/ns/mnt" 2>/dev/null) || continue
      [ "$_sdc_ns" != "$_sdc_self" ] || continue
      case "$_sdc_done_ns" in *" $_sdc_ns "*) continue ;; esac
      debug_ramdisk_leak_in "/proc/$_sdc_p/mountinfo" || continue
      _sdc_mp=$("$BB" awk -v m="$MAGISKTMP" '
        $5 == m || index($5, m "/") == 1 {
          if (length($5) > max) { max = length($5); line = $5 }
        }
        END { if (line != "") print line }
      ' "/proc/$_sdc_p/mountinfo" 2>/dev/null)
      [ -n "$_sdc_mp" ] || continue
      if "$BB" nsenter -t "$_sdc_p" -m -- "$BB" umount -l "$_sdc_mp" 2>/dev/null; then
        _sdc_total=$((_sdc_total + 1))
        _sdc_moved=1
        _sdc_done_ns="$_sdc_done_ns$_sdc_ns "
      fi
    done
    [ "$_sdc_moved" = 1 ] || break
    _sdc_rounds=$((_sdc_rounds + 1))
  done
  _sdc_left=$("$BB" awk -v m="$MAGISKTMP" '
    $2 == m || index($2, m "/") == 1 { print FILENAME }
  ' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
  if [ -n "$_sdc_left" ]; then
    _sdc_seen=" "
    for _sdc_f in $_sdc_left; do
      [ -r "$_sdc_f" ] || continue
      _sdc_p=${_sdc_f#/proc/}; _sdc_p=${_sdc_p%/mounts}
      case "$_sdc_p" in ''|*[!0-9]*) continue ;; esac
      _sdc_ns=$(readlink "/proc/$_sdc_p/ns/mnt" 2>/dev/null) || continue
      [ "$_sdc_ns" != "$_sdc_self" ] || continue
      case "$_sdc_seen" in *" $_sdc_ns "*) continue ;; esac
      _sdc_seen="$_sdc_seen$_sdc_ns "
      if debug_ramdisk_leak_in "/proc/$_sdc_p/mountinfo"; then
        _sdc_left_ns=$((_sdc_left_ns + 1))
      fi
    done
  fi
  [ "$_sdc_total" -gt 0 ] && echo "[session] removed $_sdc_total propagated $MAGISKTMP mount(s)"
  if [ "$_sdc_left_ns" -gt 0 ]; then
    echo "[session] WARNING: $MAGISKTMP tmpfs/child mount still visible in $_sdc_left_ns other mount namespace(s)"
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
  _sdp_why=""
  if ! debug_ramdisk_self_ok; then
    _sdp_why="self-top-not-private-tmpfs-or-shared-mount"
    return 1
  fi
  _sdp_self=$(readlink /proc/self/ns/mnt 2>/dev/null) || return 1
  _sdp_files=$(bb_awk -v m="$MAGISKTMP" '
    $2 == m || index($2, m "/") == 1 { print FILENAME }
  ' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
  for _sdp_f in $_sdp_files; do
    [ -r "$_sdp_f" ] || continue
    _sdp_p=${_sdp_f#/proc/}; _sdp_p=${_sdp_p%/mounts}
    case "$_sdp_p" in ''|*[!0-9]*) continue ;; esac
    _sdp_ns=$(readlink "/proc/$_sdp_p/ns/mnt" 2>/dev/null) || continue
    [ "$_sdp_ns" = "$_sdp_self" ] && continue
    if debug_ramdisk_leak_in "/proc/$_sdp_p/mountinfo"; then
      _sdp_why="other-ns pid=$_sdp_p ns=$_sdp_ns"
      return 1
    fi
  done
  return 0
}

# Verify the /system/bin tmpfs mirror exists in this namespace and propagated
# to the kernel-thread namespace (pid 2/10) and every zygote namespace, with
# magisk/su resolving to the live magiskd executable inode.
# Count /system/bin tmpfs layers with BusyBox from /data when available. A
# multi-layer teardown can leave a placeholder tmpfs exposed at /system/bin
# after one rollback (mount propagation strips the per-file submounts from the
# surviving layer), so invoking /system/bin/awk between rollbacks would fail
# with Exec format error and falsely report that no layers remain.
tmpfs_mount_count() {
  if [ -x "$BB" ]; then
    "$BB" awk -v m=/system/bin '$2 == m && $3 == "tmpfs" { n++ } END { print n + 0 }' "$1" 2>/dev/null
  else
    awk -v m=/system/bin '$2 == m && $3 == "tmpfs" { n++ } END { print n + 0 }' "$1" 2>/dev/null
  fi
}

# Detach every stacked /system/bin tmpfs mirror layer until the real system
# directory is exposed. The builder scans the visible /system/bin and aborts if
# a stale mirror layer still contributes a `su` bind mount, so a fixed small
# retry count is not enough after repeated stale/failed runs. Keep detaching
# through the intermediate placeholder state, and only clean/rebuild the clone
# once no tmpfs layer remains and the real /system/bin is executable again.
detach_system_bin_mirror() {
  _dsb_n=0
  while :; do
    _dsb_left=$(tmpfs_mount_count /proc/mounts)
    case "$_dsb_left" in ''|*[!0-9]*) _dsb_left=1 ;; esac
    [ "$_dsb_left" -gt 0 ] || break
    [ "$_dsb_n" -lt 64 ] || break
    /data/local/tmp/submount rollback "$CLONE" >/dev/null 2>&1 || break
    _dsb_n=$((_dsb_n + 1))
  done
  _dsb_left=$(tmpfs_mount_count /proc/mounts)
  case "$_dsb_left" in ''|*[!0-9]*) _dsb_left=1 ;; esac
  if [ "$_dsb_left" -gt 0 ]; then
    echo "[session] WARNING: /system/bin still has $_dsb_left tmpfs mirror layer(s)"
    return 1
  fi
  if ! /system/bin/sh -c 'exit 0' >/dev/null 2>&1; then
    echo "[session] WARNING: real /system/bin is not executable after mirror teardown"
    return 1
  fi
  [ "$_dsb_n" -gt 0 ] && echo "[session] detached $_dsb_n stale /system/bin mirror layer(s)"
  return 0
}

mirror_propagation_ok() {
  _mp_d=$1
  _mp_ok=1
  if mounted_tmpfs_at /system/bin && [ "$(tmpfs_mount_count /proc/mounts)" = 1 ] \
      && [ -e /system/bin/magisk ] && [ -e /system/bin/su ] \
      && [ "$(stat -Lc '%d:%i' /system/bin/magisk 2>/dev/null)" = "$_mp_d" ] \
      && [ "$(stat -Lc '%d:%i' /system/bin/su 2>/dev/null)" = "$_mp_d" ]; then
    :
  else
    echo "[session] mirror not healthy in current namespace (layers=$(tmpfs_mount_count /proc/mounts) magisk=$(stat -Lc '%d:%i' /system/bin/magisk 2>/dev/null) su=$(stat -Lc '%d:%i' /system/bin/su 2>/dev/null) want=$_mp_d)"
    _mp_ok=0
  fi
  _mp_ip=$(init_ns_pid)
  if [ -n "$_mp_ip" ]; then
    if [ -d "/proc/$_mp_ip/root/system/bin" ] \
        && [ "$(tmpfs_mount_count "/proc/$_mp_ip/mounts")" = 1 ] \
        && [ "$(stat -Lc '%d:%i' "/proc/$_mp_ip/root/system/bin/magisk" 2>/dev/null)" = "$_mp_d" ] \
        && [ -e "/proc/$_mp_ip/root/system/bin/su" ]; then
      :
    else
      echo "[session] mirror not propagated to pid $_mp_ip namespace (layers=$(tmpfs_mount_count "/proc/$_mp_ip/mounts"))"
      _mp_ok=0
    fi
  fi
  _mp_zseen=" "
  for _mp_z in $(pidof zygote64 zygote 2>/dev/null); do
    case "$_mp_zseen" in *" $_mp_z "*) continue ;; esac
    _mp_zseen="$_mp_zseen$_mp_z "
    [ -d "/proc/$_mp_z/root/system/bin" ] || continue
    if [ "$(tmpfs_mount_count "/proc/$_mp_z/mounts")" = 1 ] \
        && [ "$(stat -Lc '%d:%i' "/proc/$_mp_z/root/system/bin/magisk" 2>/dev/null)" = "$_mp_d" ] \
        && [ -e "/proc/$_mp_z/root/system/bin/su" ]; then
      :
    else
      echo "[session] mirror not propagated to zygote $_mp_z namespace (layers=$(tmpfs_mount_count "/proc/$_mp_z/mounts"))"
      _mp_ok=0
    fi
  done
  [ "$_mp_ok" = 1 ]
}

# --- /debug_ramdisk namespace bridge -----------------------------------------
# magiskd and the init/shell namespace see the Magisk tmpfs at /debug_ramdisk,
# but Android's isolated zygote/app mount namespaces only see the underlying
# empty ext4 /debug_ramdisk. An app-UID su client in such a namespace therefore
# cannot open /debug_ramdisk/.magisk/device/socket (ENOENT), aborts in
# SuRequest::write_to_fd(), and the manager UI disables Superuser/Modules.
#
# Install a private root tmpfs bind inside each isolated zygote namespace
# through the shared /system/bin tmpfs mirror:
#   1. create /system/bin/.hx in the shared mirror and bind /debug_ramdisk to it
#      (the bind propagates to every slave namespace);
#   2. in each zygote namespace bind /system/bin/.hx onto /debug_ramdisk and
#      make it private;
#   3. unmount and remove /system/bin/.hx everywhere; the private binds retain
#      the same Magisk superblock and new app processes inherit them from
#      zygote without ever seeing .hx.

# Print one isolated zygote PID per distinct non-init mount namespace.
isolated_zygote_pids() {
  _siz_self=$(readlink /proc/self/ns/mnt 2>/dev/null)
  _siz_seen=" "
  for _siz_name in zygote64 zygote app_zygote; do
    for _siz_p in $(pidof "$_siz_name" 2>/dev/null); do
      case "$_siz_p" in ''|*[!0-9]*) continue ;; esac
      [ -r "/proc/$_siz_p/ns/mnt" ] || continue
      _siz_ns=$(readlink "/proc/$_siz_p/ns/mnt" 2>/dev/null) || continue
      [ -n "$_siz_ns" ] && [ "$_siz_ns" != "$_siz_self" ] || continue
      case "$_siz_seen" in *" $_siz_ns "*) continue ;; esac
      _siz_seen="$_siz_seen$_siz_ns "
      echo "$_siz_p"
    done
  done
}

# True when $BRIDGE_DIR has a mount in the given namespace ("self" or a PID).
# With an empty device argument any mount matches; otherwise only a root tmpfs
# of the wanted device.
bridge_mount_in_pid() {
  _sbm_p=$1
  _sbm_want=${2:-}
  if [ "$_sbm_p" = self ]; then
    _sbm_file=/proc/self/mountinfo
  else
    _sbm_file=/proc/$_sbm_p/mountinfo
  fi
  bb_awk -v d="$BRIDGE_DIR" -v wantdev="$_sbm_want" '
    $5 == d {
      sep = 0
      for (i = 7; i <= NF; i++) {
        if ($i == "-") { sep = i; break }
      }
      fst = (sep > 0 ? $(sep + 1) : "")
      if (wantdev == "") { found = 1 }
      else if (fst == "tmpfs" && $3 == wantdev && $4 == "/") { found = 1 }
    }
    END { exit found ? 0 : 1 }
  ' "$_sbm_file" 2>/dev/null
}

# True when a zygote namespace has exactly one topmost private Magisk tmpfs
# bind at /debug_ramdisk, no child mounts, and a reachable daemon socket.
zygote_bridge_valid() {
  _sbv_p=$1
  _sbv_dev=$2
  case "$_sbv_p" in ''|*[!0-9]*) return 1 ;; esac
  [ -n "$_sbv_dev" ] || return 1
  [ -S "/proc/$_sbv_p/root$MAGISKTMP/.magisk/device/socket" ] || return 1
  bb_awk -v m="$MAGISKTMP" -v wantdev="$_sbv_dev" '
    $5 == m || index($5, m "/") == 1 {
      if (index($5, m "/") == 1) { bad = 1; next }
      sep = 0; shared = 0
      for (i = 7; i <= NF; i++) {
        if ($i == "-") { sep = i; break }
        if ($i ~ /^(shared|master):/) shared = 1
      }
      fst = (sep > 0 ? $(sep + 1) : "")
      src = (sep > 0 ? $(sep + 2) : "")
      if (fst == "tmpfs") ntmp++
      n++
      id[n] = $1; par[n] = $2; dev[n] = $3; roots[n] = $4
      fsts[n] = fst; srcs[n] = src; shs[n] = shared
    }
    END {
      if (n == 0) exit 1
      for (i = 1; i <= n; i++) haschild[par[i]] = 1
      top = 0
      for (i = 1; i <= n; i++) if (!haschild[id[i]]) top = i
      exit (top && !bad && ntmp == 1 && fsts[top] == "tmpfs" && dev[top] == wantdev && roots[top] == "/" && srcs[top] == "magisk" && !shs[top]) ? 0 : 1
    }
  ' "/proc/$_sbv_p/mountinfo" 2>/dev/null
}

# True when the in-memory /system/bin mirror is a single shared tmpfs layer
# with both magisk and su present, so mounts under it propagate to slaves.
system_bin_mirror_shared() {
  [ -x "$BB" ] || return 1
  mounted_tmpfs_at /system/bin || return 1
  [ "$(tmpfs_mount_count /proc/mounts)" = 1 ] || return 1
  [ -e /system/bin/magisk ] && [ -e /system/bin/su ] || return 1
  bb_awk -v m=/system/bin '
    $5 == m {
      n++
      sep = 0; shared = 0
      for (i = 7; i <= NF; i++) {
        if ($i == "-") { sep = i; break }
        if ($i ~ /^shared:/) shared = 1
      }
      if (shared) sh = 1
      if (sep <= 0 || $(sep + 1) != "tmpfs") bad = 1
    }
    END { exit (n == 1 && sh && !bad) ? 0 : 1 }
  ' /proc/self/mountinfo 2>/dev/null
}

# Unmount /system/bin/.hx in this namespace and any zygote namespace, then
# remove the helper directory. Never removes the directory while mounted.
cleanup_bridge_artifacts() {
  [ -x "$BB" ] || return 1
  _sba_n=0
  while bridge_mount_in_pid self "" && [ "$_sba_n" -lt 8 ]; do
    "$BB" umount -l "$BRIDGE_DIR" 2>/dev/null || break
    _sba_n=$((_sba_n + 1))
  done
  bridge_mount_in_pid self "" && return 1
  # Find any other mount namespace that still carries a propagated copy.
  _sba_self=$(readlink /proc/self/ns/mnt 2>/dev/null) || _sba_self=""
  _sba_seen=" "
  _sba_files=$("$BB" awk -v d="$BRIDGE_DIR" '$2 == d { print FILENAME }' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
  for _sba_f in $_sba_files; do
    [ -r "$_sba_f" ] || continue
    _sba_p=${_sba_f#/proc/}; _sba_p=${_sba_p%/mounts}
    case "$_sba_p" in ''|*[!0-9]*) continue ;; esac
    _sba_ns=$(readlink "/proc/$_sba_p/ns/mnt" 2>/dev/null) || continue
    [ "$_sba_ns" != "$_sba_self" ] || continue
    case "$_sba_seen" in *" $_sba_ns "*) continue ;; esac
    _sba_seen="$_sba_seen$_sba_ns "
    _sba_n=0
    while bridge_mount_in_pid "$_sba_p" "" && [ "$_sba_n" -lt 8 ]; do
      "$BB" nsenter -t "$_sba_p" -m -- "$BB" umount -l "$BRIDGE_DIR" 2>/dev/null || break
      _sba_n=$((_sba_n + 1))
    done
  done
  bridge_mount_in_pid self "" && return 1
  if [ -e "$BRIDGE_DIR" ] || [ -L "$BRIDGE_DIR" ]; then
    "$BB" rmdir "$BRIDGE_DIR" 2>/dev/null || rmdir "$BRIDGE_DIR" 2>/dev/null || \
      "$BB" rm -f "$BRIDGE_DIR" 2>/dev/null || rm -f "$BRIDGE_DIR" 2>/dev/null || true
  fi
  if [ -e "$BRIDGE_DIR" ] || [ -L "$BRIDGE_DIR" ]; then
    return 1
  fi
  # Re-scan to prove no namespace still mounts the helper path.
  _sba_left=$("$BB" awk -v d="$BRIDGE_DIR" '$2 == d { print FILENAME; exit }' /proc/[0-9]*/mounts 2>/dev/null)
  [ -z "$_sba_left" ] || return 1
  for _sba_p in $(isolated_zygote_pids); do
    bridge_mount_in_pid "$_sba_p" "" && return 1
  done
  return 0
}

# True when local /debug_ramdisk is clean/private and every isolated zygote
# already carries the private bridge for the current Magisk tmpfs superblock.
debug_ramdisk_bridge_ok() {
  [ -x "$BB" ] || return 1
  _sbk_dev=$(magisk_tmpfs_dev)
  [ -n "$_sbk_dev" ] || return 1
  debug_ramdisk_self_ok || return 1
  [ -S "$MAGISKTMP/.magisk/device/socket" ] || return 1
  for _sbk_p in $(isolated_zygote_pids); do
    zygote_bridge_valid "$_sbk_p" "$_sbk_dev" || return 1
  done
  return 0
}

# Idempotently install/refresh the private root tmpfs bind in every isolated
# zygote namespace. Sets _sbr_total/_sbr_ok/_sbr_changed/_sbr_why.
install_debug_ramdisk_bridge() {
  _sbr_total=0; _sbr_ok=0; _sbr_changed=0; _sbr_why=""
  [ -x "$BB" ] || { _sbr_why="busybox-missing"; return 1; }
  _sbr_dev=$(magisk_tmpfs_dev)
  [ -n "$_sbr_dev" ] || { _sbr_why="local-magisk-tmpfs-not-private"; return 1; }
  [ -S "$MAGISKTMP/.magisk/device/socket" ] || { _sbr_why="local-magisk-socket-missing"; return 1; }
  debug_ramdisk_self_ok || { _sbr_why="local-debug-ramdisk-not-clean"; return 1; }
  system_bin_mirror_shared || { _sbr_why="system-bin-mirror-not-shared"; return 1; }
  cleanup_bridge_artifacts || { _sbr_why="stale-bridge-cleanup-failed"; return 1; }
  _sbr_pids=$(isolated_zygote_pids)
  [ -n "$_sbr_pids" ] || return 0
  _sbr_need=0
  for _sbr_p in $_sbr_pids; do
    _sbr_total=$((_sbr_total + 1))
    zygote_bridge_valid "$_sbr_p" "$_sbr_dev" || _sbr_need=1
  done
  if [ "$_sbr_need" = 0 ]; then
    _sbr_ok=$_sbr_total
    return 0
  fi
  mkdir "$BRIDGE_DIR" 2>/dev/null || { _sbr_why="bridge-dir-create-failed"; return 1; }
  chmod 0755 "$BRIDGE_DIR" 2>/dev/null || true
  if ! "$BB" mount --bind "$MAGISKTMP" "$BRIDGE_DIR" 2>/dev/null; then
    cleanup_bridge_artifacts
    _sbr_why="bridge-bind-failed"
    return 1
  fi
  for _sbr_p in $_sbr_pids; do
    if zygote_bridge_valid "$_sbr_p" "$_sbr_dev"; then
      _sbr_ok=$((_sbr_ok + 1))
      continue
    fi
    _sbr_visible=0
    _sbr_wait=0
    while [ "$_sbr_wait" -lt 20 ]; do
      if bridge_mount_in_pid "$_sbr_p" "$_sbr_dev"; then
        _sbr_visible=1
        break
      fi
      sleep 0.05 2>/dev/null || sleep 1
      _sbr_wait=$((_sbr_wait + 1))
    done
    if [ "$_sbr_visible" != 1 ]; then
      _sbr_why="bridge-not-visible-in-zygote-$_sbr_p"
      continue
    fi
    # Remove any leaked child mounts beneath /debug_ramdisk first.
    _sbr_loop=0
    while [ "$_sbr_loop" -lt 16 ]; do
      _sbr_child=$(bb_awk -v m="$MAGISKTMP" '
        index($5, m "/") == 1 {
          if (length($5) > max) { max = length($5); line = $5 }
        }
        END { if (line != "") print line }
      ' "/proc/$_sbr_p/mountinfo" 2>/dev/null)
      [ -n "$_sbr_child" ] || break
      "$BB" nsenter -t "$_sbr_p" -m -- "$BB" umount -l "$_sbr_child" 2>/dev/null || break
      _sbr_loop=$((_sbr_loop + 1))
    done
    # Drop stale or shared topmost tmpfs layers, preserving the base mount.
    _sbr_loop=0
    while [ "$_sbr_loop" -lt 8 ]; do
      _sbr_topfs=$(bb_awk -v m="$MAGISKTMP" '
        $5 == m {
          n++
          id[n] = $1; par[n] = $2; sep = 0
          for (i = 7; i <= NF; i++) if ($i == "-") { sep = i; break }
          fst[n] = (sep > 0 ? $(sep + 1) : "")
        }
        END {
          if (n == 0) exit
          for (i = 1; i <= n; i++) haschild[par[i]] = 1
          top = 0
          for (i = 1; i <= n; i++) if (!haschild[id[i]]) top = i
          if (top) print fst[top]
        }
      ' "/proc/$_sbr_p/mountinfo" 2>/dev/null)
      [ "$_sbr_topfs" = tmpfs ] || break
      "$BB" nsenter -t "$_sbr_p" -m -- "$BB" umount -l "$MAGISKTMP" 2>/dev/null || break
      _sbr_loop=$((_sbr_loop + 1))
    done
    if "$BB" nsenter -t "$_sbr_p" -m -- "$BB" mount --bind "$BRIDGE_DIR" "$MAGISKTMP" 2>/dev/null; then
      "$BB" nsenter -t "$_sbr_p" -m -- "$BB" mount --make-private "$MAGISKTMP" 2>/dev/null || true
      _sbr_changed=$((_sbr_changed + 1))
    fi
    if zygote_bridge_valid "$_sbr_p" "$_sbr_dev"; then
      _sbr_ok=$((_sbr_ok + 1))
    else
      [ -n "$_sbr_why" ] || _sbr_why="zygote-$_sbr_p-not-configured"
    fi
  done
  if ! cleanup_bridge_artifacts; then
    [ -n "$_sbr_why" ] || _sbr_why="bridge-cleanup-failed"
    return 1
  fi
  _sbr_pids=$(isolated_zygote_pids)
  _sbr_total=0
  _sbr_final=0
  for _sbr_p in $_sbr_pids; do
    _sbr_total=$((_sbr_total + 1))
    zygote_bridge_valid "$_sbr_p" "$_sbr_dev" && _sbr_final=$((_sbr_final + 1))
  done
  _sbr_ok=$_sbr_final
  if [ "$_sbr_final" != "$_sbr_total" ]; then
    [ -n "$_sbr_why" ] || _sbr_why="final-zygote-validation-failed"
    return 1
  fi
  return 0
}

echo "===== partition safety precheck ====="
for p in /system /system_ext /vendor /product /odm; do
  line=$(awk -v m="$p" '$2 == m {print; exit}' /proc/mounts 2>/dev/null)
  [ -n "$line" ] && echo "$line"
done

# --- uid-0 daemon: always start it first -------------------------------------
# This is the guaranteed backend. It is started before the Magisk payload,
# before any /system/bin mount, and before any privileged command that can
# destabilise adbd. rb_daemon itself walks the writable filesystem sockets and
# then the abstract socket. Do NOT force RB_SOCK here: a daemon launched with
# only RB_SOCK=@rootbeer_daemon has no fallback if SELinux denies the abstract
# bind, which is how the enforcing Quest 3S ended up with no backend at all.
DAEMON=/data/local/tmp/rb_daemon
RBSU=/data/local/tmp/rb_su
DLOG=/data/local/tmp/rootbeer_daemon.log
FALLBACK=none
DAEMON_STARTED=no
DAEMON_ROOT=no
DAEMON_GUARD=no

probe_daemon() {
  i=0
  while [ "$i" -lt 40 ]; do
    if "$RBSU" -c 'id -u' 2>/dev/null | grep -qx 0; then
      DAEMON_ROOT=yes
      return 0
    fi
    sleep 0.2 2>/dev/null || sleep 1
    i=$((i + 1))
  done
  return 1
}

stop_stale_daemon() {
  for p in $(pidof rb_daemon 2>/dev/null); do
    kill -9 "$p" 2>/dev/null
  done
  rm -f /data/local/tmp/rootbeer_daemon.sock \
        /data/local/tmp/rb/rootbeer_daemon.sock \
        /dev/rootbeer_daemon.sock 2>/dev/null
}

DAEMON_SOCK=auto
if [ -x "$DAEMON" ] && [ -x "$RBSU" ]; then
  : > "$DLOG" 2>/dev/null
  chmod 666 "$DLOG" 2>/dev/null
  # A previous attempt can leave a shell-owned daemon behind. It answers
  # locally but cannot return uid 0, so it must not make the new daemon exit.
  stop_stale_daemon
  # rb_daemon double-forks and calls setsid() itself, so no outer setsid is
  # needed. Clear LD_PRELOAD so the su-prompt shim is not loaded into it.
  LD_PRELOAD= "$DAEMON" >>"$DLOG" 2>&1 < /dev/null &
  DAEMON_STARTED=yes
  probe_daemon || true
  if [ "$DAEMON_ROOT" != yes ]; then
    echo "daemon probe failed; retrying with /data/local/tmp/rb socket"
    stop_stale_daemon
    RB_SOCK=/data/local/tmp/rb/rootbeer_daemon.sock LD_PRELOAD= "$DAEMON" \
      >>"$DLOG" 2>&1 < /dev/null &
    probe_daemon || true
  fi
else
  echo "WARNING: fallback daemon binaries are missing or not executable"
  ls -l "$DAEMON" "$RBSU" 2>&1
fi
DAEMON_SOCK=$(sed -n 's/^rb_daemon: listening on //p' "$DLOG" 2>/dev/null | tail -n 1)
[ -n "$DAEMON_SOCK" ] || DAEMON_SOCK=none
echo "daemon_sock=$DAEMON_SOCK"
echo "daemon_start=$DAEMON_STARTED"
echo "daemon_probe=$DAEMON_ROOT"
if [ "$DAEMON_ROOT" != yes ]; then
  echo "----- rootbeer_daemon.log (early) -----"
  cat "$DLOG" 2>/dev/null
  echo "----- daemon paths -----"
  ls -l "$DAEMON" "$RBSU" 2>&1
  ls -l /data/local/tmp/rootbeer_daemon.sock /data/local/tmp/rb/rootbeer_daemon.sock \
    /dev/rootbeer_daemon.sock 2>&1
  echo "----- daemon pids -----"
  pidof rb_daemon 2>&1
fi

# The detached guard is started at the end of the session (see below). Keeping
# it out of the bootstrap window means it can never race the Magisk payload by
# restarting magiskd while the payload is still installing.

# Magisk needs SELinux permissive: it writes /data/adb/magisk, starts
# magiskd, and creates its /debug_ramdisk mount. On a headset where the
# exploit could not clear enforce, every one of those steps is denied, so do
# not waste the session (or risk a zygote/adbd crash) on it.
ENF=$(cat /sys/fs/selinux/enforce 2>/dev/null)
if [ "$ENF" != "0" ]; then
  # The caps path clears selinux_state directly, but on a kernel whose slide
  # could not be verified this is the remaining chance to get permissive
  # without an image write. It is harmless when SELinux denies it.
  echo "SELinux enforce=$ENF; trying setenforce 0 with the landed capabilities"
  setenforce 0 2>&1 || true
  [ -w /sys/fs/selinux/enforce ] && echo 0 > /sys/fs/selinux/enforce 2>/dev/null || true
  ENF=$(cat /sys/fs/selinux/enforce 2>/dev/null)
fi
MAGISK_ATTEMPT=yes
if [ "$ENF" != "0" ]; then
  echo "SELinux enforce=$ENF: skipping the Magisk bootstrap (requires permissive)"
  MAGISK_ATTEMPT=no
fi
echo "magisk_attempt=$MAGISK_ATTEMPT"

PAYLOAD_RC=skip
APPUID=""
if [ "$MAGISK_ATTEMPT" = yes ]; then
  # Retire any supervisor from an earlier session before touching mounts: its
  # maintenance loop could otherwise sweep or rebuild mounts underneath this
  # session. session.sh starts a fresh guard after the payload succeeds.
  if [ -f /data/local/tmp/rootbeer_guard.pid ]; then
    OLD_GUARD=$(cat /data/local/tmp/rootbeer_guard.pid 2>/dev/null | tr -d '\r\n')
    case "$OLD_GUARD" in
      ''|*[!0-9]*) : ;;
      *)
        if kill -0 "$OLD_GUARD" 2>/dev/null &&
           tr '\0' ' ' <"/proc/$OLD_GUARD/cmdline" 2>/dev/null | grep -q 'guard\.sh'; then
          echo "stopping stale guard.sh (pid $OLD_GUARD)"
          kill "$OLD_GUARD" 2>/dev/null || true
          sleep 1
          kill -9 "$OLD_GUARD" 2>/dev/null || true
        fi
        ;;
    esac
  fi

  # A previous crash can leave Magisk's /debug_ramdisk tmpfs populated while
  # magiskd is dead. The payload refuses to mount over live content, so tear
  # the stale tmpfs down first. This is non-persistent; the real directory is
  # revealed again after the unmount. Clean leaked worker/module mounts and
  # leftover proptarget/propw directories first using BusyBox when present.
  if ! pidof magiskd >/dev/null 2>&1; then
    if [ -x "$BB" ]; then
      sweep_worker_leaks
    fi
    _stale_layers=0
    while mounted_tmpfs_at "$MAGISKTMP" && [ "$_stale_layers" -lt 8 ]; do
      echo "cleaning stale /debug_ramdisk tmpfs layer (magiskd is not running)"
      umount -l "$MAGISKTMP" 2>/dev/null || break
      _stale_layers=$((_stale_layers + 1))
    done
    if [ -x "$BB" ]; then
      sweep_worker_leaks
      sweep_debug_ramdisk_copies || echo "[session] WARNING: stale /debug_ramdisk copy sweep incomplete"
    fi
    cleanup_stale_magisk_dirs
    rm -rf /debug_ramdisk/.magisk 2>/dev/null
    rm -f /debug_ramdisk/magisk /debug_ramdisk/magisk32 /debug_ramdisk/magisk64 \
      /debug_ramdisk/magiskpolicy /debug_ramdisk/resetprop /debug_ramdisk/su \
      /debug_ramdisk/supolicy 2>/dev/null
  fi

  # Remove any stale /system_ext/bin overlay before the payload reuses Magisk
  # binaries. On a clean device this only validates the real directory.
  if repair_system_ext_bin; then
    echo "system_ext_bin_pre=ok"
  else
    echo "system_ext_bin_pre=fail"
  fi

  # /data/adb is created by a Magisk install. A clean headset has no such
  # directory, and /data is 0771 system:system. The fake cred carries
  # CAP_DAC_OVERRIDE, but keep the fallback path: if fewer capabilities land,
  # create the parent as the /data owner (uid 1000) with mode 0773 so the
  # uid-0 payload can traverse it and create children. Magisk's own chmod 0700
  # is best-effort (`log_ok()`) and may be skipped.
  ADB_USABLE=no
  if [ -d /data/adb ]; then
    if ( : > /data/adb/.rootbeer_write_probe ) 2>/dev/null; then
      rm -f /data/adb/.rootbeer_write_probe 2>/dev/null
      ADB_USABLE=yes
    fi
  else
    DATA_UID=$(stat -c %u /data 2>/dev/null)
    [ -n "$DATA_UID" ] || DATA_UID=1000
    echo "creating /data/adb via asuid $DATA_UID (CAP_SETUID)"
    if /data/local/tmp/asuid "$DATA_UID" /system/bin/mkdir -m 0773 /data/adb 2>&1; then
      ADB_USABLE=yes
      echo "/data/adb created: $(stat -c '%a %u:%g' /data/adb 2>/dev/null)"
    else
      echo "WARNING: could not create /data/adb"
    fi
  fi

  # A previous runtime Magisk can leave /data/adb root:root 0700. The current
  # fake cred carries full capabilities, but if a capability-limited root
  # cannot create /data/adb/magisk, mount a private tmpfs over it so the
  # payload still has a fresh directory. The original contents are hidden only
  # until reboot; mounting is skipped while magiskd is already alive so a
  # working install is never covered.
  if [ "$ADB_USABLE" != yes ] && [ -d /data/adb ] && ! pidof magiskd >/dev/null 2>&1; then
    echo "WARNING: /data/adb is not writable by uid 0 (owner $(stat -c '%a %u:%g' /data/adb 2>/dev/null)); mounting a private tmpfs for this boot"
    if mount -t tmpfs -o mode=0700,size=256m tmpfs /data/adb 2>&1; then
      ADB_USABLE=yes
      echo "adb_tmpfs=1 (the previous /data/adb is hidden until reboot)"
    else
      echo "WARNING: could not mount tmpfs on /data/adb; the Magisk bootstrap will fail"
    fi
  fi
  if [ "$ADB_USABLE" = yes ]; then
    mkdir -p /data/adb/magisk 2>/dev/null || true
    echo "adb_usable=1 mode=$(stat -c '%a %u:%g' /data/adb 2>/dev/null)"
  fi

  echo "===== payload ====="
  # Load the su-prompt FIFO shim into magiskd (and its helpers). The shim only
  # touches paths containing "su_request_"; everything else passes through.
  SHIM=/data/local/tmp/librootbeer_su.so
  if [ -f "$SHIM" ] && [ -r "$SHIM" ]; then
    export LD_PRELOAD="$SHIM"
    echo "su-prompt shim: $SHIM"
  else
    echo "WARNING: su-prompt shim missing; new su requests may be silently denied"
  fi
  export IONSTACK_APK=/data/local/tmp/HorizonX-Magisk.apk
  export SL_RESTART_ZYGOTE=0
  # Keep the payload's own stage result so a failure is diagnosable on devices
  # where Magisk cannot bootstrap.
  export IONSTACK_PAYLOAD_RESULT=/data/local/tmp/rootbeer_payload_result
  : > "$IONSTACK_PAYLOAD_RESULT" 2>/dev/null
  chmod 666 "$IONSTACK_PAYLOAD_RESULT" 2>/dev/null
  sh /data/local/tmp/singularity_magisk.sh
  PAYLOAD_RC=$?
  echo "payload_rc=$PAYLOAD_RC"
  unset LD_PRELOAD

  echo "===== state ====="
  echo "enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null) getenforce=$(getenforce 2>/dev/null)"
  # Loading the live sepolicy must not flip the kernel back to enforcing.
  if [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" != "0" ]; then
    echo "WARNING: SELinux is not permissive after the Magisk payload; restoring setenforce 0"
    setenforce 0 2>&1 || true
    echo 0 > /sys/fs/selinux/enforce 2>/dev/null || true
    echo "enforce_after_payload=$(cat /sys/fs/selinux/enforce 2>/dev/null) getenforce=$(getenforce 2>/dev/null)"
  fi
  echo "magiskd=$(pidof magiskd)"
  ls -ld /debug_ramdisk /debug_ramdisk/.magisk /debug_ramdisk/magisk64 2>&1
  # The payload now provides BusyBox on every successful extraction. Repair
  # and validate /system_ext/bin again in case a boot stage recreated it, and
  # sweep any leaked worker/module mounts left in any namespace.
  if repair_system_ext_bin; then
    echo "system_ext_bin_post=ok"
  else
    echo "system_ext_bin_post=fail"
  fi
  cleanup_stale_magisk_dirs
  sweep_worker_leaks
  if [ -x "$BB" ]; then
    cleanup_bridge_artifacts || echo "[session] WARNING: stale bridge helper mount/dir cleanup failed"
  fi
  # /debug_ramdisk must be private in the namespace magiskd shares with this
  # session so its worker/module child mounts can never propagate again, and
  # no other mount namespace (zygotes/apps/kernel threads) may see a tmpfs at
  # that path or any child mount beneath it. Bare propagated copies of the
  # empty base directory are harmless. Never cross-namespace unmount while our
  # own tmpfs exists: unmount propagation through the shared root would remove
  # our mount too. The payload already tears stale copies down before a rebuild.
  if pidof magiskd >/dev/null 2>&1; then
    if mounted_tmpfs_at "$MAGISKTMP"; then
      make_debug_ramdisk_private || true
      if debug_ramdisk_privacy_ok; then
        echo "debug_ramdisk_private=yes"
      else
        echo "debug_ramdisk_private=no ($_sdp_why)"
      fi
    else
      echo "debug_ramdisk_private=not_mounted"
    fi
  else
    echo "debug_ramdisk_private=skipped (magiskd not running)"
  fi
  # Build the mirror in a writable directory. Earlier capability-limited
  # plants could not mkdir under /dev; /data/local/tmp is widened to 0777 by
  # the host one-click.
  CLONE=/data/local/tmp/suclone
  # The payload extracts magisk64 to /debug_ramdisk, but if a stale tmpfs had
  # to be cleaned above the binary is still in /data/adb/magisk.
  MAGISK64=/debug_ramdisk/magisk64
  [ -x "$MAGISK64" ] || MAGISK64=/data/adb/magisk/magisk64
  echo "===== inject /system/bin mirror (in-memory only) ====="
  # `su --version` exits 0 even when magiskd is dead, so it cannot be used to
  # decide that a mirror is healthy. A mirror is only healthy when magiskd is
  # alive, /system/bin is a tmpfs mirror, magisk and su are the exact same
  # inode as the running magiskd executable, root su answers, and the mount
  # propagated to the kernel-thread namespace and every zygote namespace.
  # Magisk's is_client() check rejects a non-root caller (the app) when a
  # previous tmpfs left an older magisk64 behind; a mirror that did not
  # propagate is invisible to app processes forked from zygote.
  MAGISK_PID=$(pidof magiskd 2>/dev/null | awk '{print $1}')
  DAEMON_ID=""
  [ -n "$MAGISK_PID" ] && DAEMON_ID=$(stat -Lc '%d:%i' "/proc/$MAGISK_PID/exe" 2>/dev/null)
  MIRROR_ACTIVE=no
  if [ -n "$DAEMON_ID" ] && [ -e /system/bin/su ] && [ -e /system/bin/magisk ]; then
    if ! mounted_tmpfs_at /system/bin; then
      echo "stale mirror: /system/bin is not a tmpfs mount"
    elif [ "$(stat -Lc '%d:%i' /system/bin/magisk 2>/dev/null)" != "$DAEMON_ID" ] || \
         [ "$(stat -Lc '%d:%i' /system/bin/su 2>/dev/null)" != "$DAEMON_ID" ]; then
      echo "stale mirror: /system/bin/magisk=$(stat -Lc '%d:%i' /system/bin/magisk 2>/dev/null) /system/bin/su=$(stat -Lc '%d:%i' /system/bin/su 2>/dev/null) magiskd=$DAEMON_ID"
    elif ! mirror_propagation_ok "$DAEMON_ID"; then
      echo "mirror present but not fully propagated"
    elif timeout -k 2 8 /system/bin/su -c 'id -u' 2>/dev/null | grep -qx 0; then
      MIRROR_ACTIVE=yes
    else
      echo "mirror present but su did not answer as uid 0"
    fi
  elif [ -n "$DAEMON_ID" ]; then
    echo "mirror missing /system/bin/su or /system/bin/magisk"
  fi
  if [ "$MIRROR_ACTIVE" = yes ]; then
    echo "mirror already active and fully propagated; skipping rebuild"
    submount_rc=0
    echo "mirror_propagation=ok"
  else
    # Tear down a previous mirror first. A plain umount of the clone leaves
    # the nested `su` bind mount behind, which makes the builder abort with
    # EEXIST and leaves /system/bin unusable. `rollback` detaches the mirror
    # from /system/bin and restores the real system directory. Repeated runs
    # can stack tmpfs layers, so detach until the real directory is exposed.
    # This only runs when the mirror is absent/stale/incomplete, so a working
    # mirror is never lost.
    if detach_system_bin_mirror; then
      umount -l "$CLONE" 2>/dev/null
      rm -rf "$CLONE" 2>/dev/null
      mkdir -p "$CLONE" 2>/dev/null
      echo "magisk64=$MAGISK64"
      /data/local/tmp/submount build "$CLONE" "$MAGISK64"
      submount_rc=$?
    else
      submount_rc=1
    fi
    if [ "$submount_rc" = 0 ] && [ -n "$DAEMON_ID" ] \
        && ! mirror_propagation_ok "$DAEMON_ID"; then
      echo "WARNING: mirror propagation incomplete after build; retrying once"
      if detach_system_bin_mirror; then
        umount -l "$CLONE" 2>/dev/null
        rm -rf "$CLONE" 2>/dev/null
        mkdir -p "$CLONE" 2>/dev/null
        /data/local/tmp/submount build "$CLONE" "$MAGISK64"
        submount_rc=$?
      else
        submount_rc=1
      fi
    fi
    if [ "$submount_rc" = 0 ] && [ -n "$DAEMON_ID" ]; then
      if mirror_propagation_ok "$DAEMON_ID"; then
        echo "mirror_propagation=ok"
      else
        echo "mirror_propagation=incomplete"
      fi
    fi
  fi
  echo "submount_rc=$submount_rc"
  # Give every isolated zygote namespace a private view of the live Magisk
  # tmpfs at /debug_ramdisk so app processes forked from zygote can reach the
  # daemon socket and the manager UI becomes functional. The helper mount under
  # /system/bin is removed again; only the private root binds remain.
  if [ -n "${MAGISK_PID:-}" ] && mounted_tmpfs_at "$MAGISKTMP"; then
    if install_debug_ramdisk_bridge; then
      echo "debug_ramdisk_bridge=ok zygotes=$_sbr_ok/$_sbr_total changed=$_sbr_changed"
    else
      echo "debug_ramdisk_bridge=incomplete ($_sbr_why) zygotes=$_sbr_ok/$_sbr_total changed=$_sbr_changed"
    fi
  else
    echo "debug_ramdisk_bridge=skipped (magiskd or /debug_ramdisk not ready)"
  fi
  if [ -x "$BB" ]; then
    if debug_ramdisk_privacy_ok; then
      echo "debug_ramdisk_privacy=ok"
    else
      echo "debug_ramdisk_privacy=fail ($_sdp_why)"
    fi
  fi
  # pidof returns every zygote thread/process and some stub zygotes share this
  # init/shell namespace; pick one representative from an isolated zygote ns.
  ZY=$(isolated_zygote_pids | head -n 1)
  echo "zygote64=${ZY:-none}"
  ls -l /system/bin/su 2>&1
  # Exercise the exact path an app uses: drop to the Magisk manager's app uid
  # and ask su for root. Root-only `su -c id` passes even with a stale magisk64
  # inode, so this is the check that catches a broken mirror before the flow
  # reports success. The manager package is installed by singularity_magisk.sh
  # just above, so no separate app is required on the device.
  APPUID=$(pm list packages -U com.horizonx.magisk 2>/dev/null |
    sed -n 's/.*uid:\([0-9]*\).*/\1/p' | head -n 1)
  if [ -n "$APPUID" ]; then
    # Allow the manager's own UID before asking su as that UID. Otherwise the
    # unrenderable VR prompt blocks this verification and the whole session
    # hangs here, even though magiskd is healthy.
    if [ -x /debug_ramdisk/magisk64 ]; then
      timeout -k 2 10 /debug_ramdisk/magisk64 --sqlite \
        "INSERT OR REPLACE INTO policies(uid,policy,until,logging,notification) VALUES($APPUID,2,0,1,0)" \
        >/dev/null 2>&1
    fi
    app_out=$(timeout -k 2 10 /data/local/tmp/asuid "$APPUID" /system/bin/su -c 'id -u' 2>&1)
    app_rc=$?
    app_out=$(printf '%s' "$app_out" | tr -d '\r')
    echo "app_uid=$APPUID"
    echo "app_uid_su=$app_out"
    echo "app_uid_su_rc=$app_rc"
  else
    echo "WARNING: Magisk manager package com.horizonx.magisk not found; cannot run app-UID su verification"
  fi
  timeout -k 2 15 /system/bin/su -c 'id' 2>&1
  echo "init_su_rc=$?"

  echo "===== verify (zygote ns) ====="
  if [ -n "$ZY" ]; then
    "$BB" nsenter -t "$ZY" -m -- "$BB" sh -c '
      echo "ns=$(readlink /proc/self/ns/mnt)"
      if [ -S /debug_ramdisk/.magisk/device/socket ]; then
        echo "zygote_socket=yes"
      else
        echo "zygote_socket=no"
      fi
      ls -l /system/bin/su 2>&1
      timeout -k 2 15 /system/bin/su -c id 2>&1
      echo "zygote_su_rc=$?"
    ' 2>&1
    # Exercise the exact app-namespace failure path: app UID, inside the
    # isolated zygote mount namespace, invoking su --mount-master. The manager
    # UID was allowed in the policy table just above, so no VR prompt hangs.
    if [ -n "${APPUID:-}" ]; then
      zyg_out=$(timeout -k 2 15 "$BB" nsenter -t "$ZY" -m -- \
        /data/local/tmp/asuid "$APPUID" /system/bin/su --mount-master -c 'id -u' 2>&1)
      zyg_rc=$?
      zyg_out=$(printf '%s' "$zyg_out" | tr -d '\r')
      echo "zygote_app_uid=$APPUID"
      echo "zygote_app_su_mount_master=$zyg_out"
      echo "zygote_app_su_mount_master_rc=$zyg_rc"
    else
      echo "WARNING: APPUID unknown; zygote app-UID su verification skipped"
    fi
  else
    echo "WARNING: no isolated zygote found; zygote namespace verification skipped"
  fi

  echo "===== verify mirror visibility (no su prompt) ====="
  # Use the installed Magisk manager: while it is running, check that
  # /system/bin/su and the Magisk daemon socket are visible inside its mount
  # namespace without invoking su there. The real app-UID check above ran in
  # the fresh zygote namespace, which every newly forked app inherits.
  APP_PKG=com.horizonx.magisk
  app_pid=$(pidof "$APP_PKG" 2>/dev/null | awk '{print $1}')
  app_uid=$(pm list packages -U "$APP_PKG" 2>/dev/null | tr ' ' '\n' |
    sed -n 's/^uid://p' | head -n 1)
  echo "app: pkg=$APP_PKG pid=${app_pid:-none} uid=${app_uid:-none}"
  if [ -n "$app_pid" ] && [ -n "$app_uid" ]; then
    "$BB" nsenter -t "$app_pid" -m -- /data/local/tmp/asuid "$app_uid" sh -c '
      id
      ls -l /system/bin/su 2>&1
      if [ -S /debug_ramdisk/.magisk/device/socket ]; then
        echo "manager_ns_socket=yes"
      else
        echo "manager_ns_socket=no"
      fi
    ' 2>&1
  else
    echo "manager process not running; app-UID su was verified in the zygote namespace"
  fi

  echo "===== magisk db ====="
  timeout -k 2 10 /debug_ramdisk/magisk64 --sqlite 'SELECT uid,policy,until,logging,notification FROM policies ORDER BY uid' 2>&1
  timeout -k 2 10 /debug_ramdisk/magisk64 --sqlite 'SELECT * FROM settings' 2>&1

  echo "===== final mounts under /system/bin ====="
  grep ' /system/bin ' /proc/self/mountinfo 2>&1
fi

# --- final backend -----------------------------------------------------------
# Magisk's su is preferred when it actually answers. Otherwise the uid-0
# daemon that was started at the top is the backend. The daemon stays running
# as a hot spare even when Magisk wins, so root survives a later magiskd death
# or zygote restart.
if [ -x /system/bin/su ] && timeout -k 2 10 /system/bin/su -c 'id -u' 2>/dev/null | grep -qx 0; then
  FALLBACK=magisk
elif [ "$DAEMON_ROOT" = yes ]; then
  echo "Magisk su is not usable; using the uid-0 fallback daemon"
  FALLBACK=daemon
elif [ "$DAEMON_STARTED" = yes ]; then
  echo "WARNING: fallback daemon did not answer"
  # One last synchronous probe before giving up. The guard may have started a
  # daemon after the early probe, and a socket can take a moment to appear.
  sleep 1
  if "$RBSU" -c 'id -u' 2>/dev/null | grep -qx 0; then
    DAEMON_ROOT=yes
    echo "Magisk su is not usable; using the uid-0 fallback daemon"
    FALLBACK=daemon
  else
    echo "----- rootbeer_daemon.log -----"
    cat "$DLOG" 2>/dev/null
    echo "----- daemon paths -----"
    ls -l "$DAEMON" "$RBSU" 2>&1
    echo "----- daemon pids -----"
    pidof rb_daemon 2>&1
  fi
fi
echo "root_backend=$FALLBACK"
[ "$DAEMON_STARTED" = yes ] && echo "daemon_spare=started"

# --- Magisk Superuser list ---------------------------------------------------
# The su prompt activity cannot render on this VR headset: it opens as a 1x1
# panel and the request FIFO blocks, so an unlisted app's su call deadlocks.
# Seed the Magisk policy table with every user app as Deny instead. Magisk's
# Superuser screen is a normal 2D panel, so the user can grant root there.
# Existing rows (allowed apps, the manager) are preserved.
if [ "$FALLBACK" = magisk ]; then
  POLICY_SQL=/data/local/tmp/rootbeer_policy.sql
  : > "$POLICY_SQL"
  MGR_PKG=$(pm list packages 2>/dev/null | tr -d '\r' | sed -n 's/^package://p' |
    awk '$0 == "com.horizonx.magisk" { print; exit }')
  MGR_UID=
  if [ -n "$MGR_PKG" ]; then
    MGR_UID=$(pm list packages -U "$MGR_PKG" 2>/dev/null |
      sed -n 's/.*uid:\([0-9]*\).*/\1/p' | head -n 1)
  fi
  OWN_UID=$MGR_UID
  # The manager needs root itself; keep it allowed.
  for u in "$MGR_UID" "$OWN_UID"; do
    [ -n "$u" ] &&
      echo "INSERT OR REPLACE INTO policies(uid,policy,until,logging,notification) VALUES($u,2,0,1,0);" >> "$POLICY_SQL"
  done
  SKIP=" 0 1000 2000 $OWN_UID $MGR_UID "
  if [ "${RB_SEED_DENY:-1}" = 1 ]; then
    pm list packages -3 -U 2>/dev/null | while read -r pkg uidf; do
      u=${uidf#uid:}
      case "$u" in ''|*[!0-9]*) continue ;; esac
      case "$SKIP" in *" $u "*) continue ;; esac
      echo "INSERT OR IGNORE INTO policies(uid,policy,until,logging,notification) VALUES($u,1,0,1,0);" >> "$POLICY_SQL"
    done
  fi
  if [ -s "$POLICY_SQL" ]; then
    timeout -k 2 15 /debug_ramdisk/magisk64 --sqlite "$(cat "$POLICY_SQL")" 2>&1
    echo "magisk_policies=$(timeout -k 2 10 /debug_ramdisk/magisk64 --sqlite 'SELECT count(*) FROM policies' 2>/dev/null)"
  fi
  # Magisk Manager caches Info.env / root status at process startup. If it was
  # already running in the background before magiskd came up, bringing it to the
  # foreground shows Superuser and Modules greyed out even though su works.
  # Force-stop it once here so the next launch cold-starts against live magiskd.
  if [ "${RB_RESET_MAGISK_UI:-1}" = 1 ] && [ -n "$MGR_PKG" ]; then
    am force-stop "$MGR_PKG" 2>/dev/null || true
    echo "magisk_mgr_reset=$MGR_PKG"
  fi
fi

# --- native root-tool compatibility -----------------------------------------
# Some on-device root tools (Quest Tools, several patchers) look for
# /data/local/tmp/su specifically instead of resolving `su` from PATH. When
# that path is missing they run their file operations as their own app UID,
# which cannot read another app's private native libraries in
# /data/app/.../lib/<abi>/, so a patch fails with
#   cp: .../libmain.so: Permission denied
# Publish the verified Magisk su there. Nothing in this block executes the
# file: /data/local/tmp is world-writable, so a planted binary must never be
# run as this app's UID. Only a byte-identical copy of Magisk's su is replaced
# (a copy fails Magisk's is_client() check for app UIDs); anything else is left
# alone.
# BEGIN tmp-su rule
# Native root tools (Quest Tools and several patchers) hard-code this path.
# Nothing here executes the file: /data/local/tmp is world-writable, so a
# planted binary must never be run by the guard. Only a byte-identical copy of
# Magisk's su is replaced (a copy fails Magisk's is_client() for app UIDs);
# anything else is left alone.
TMP_SU=/data/local/tmp/su
SU_BIN=/system/bin/su
tmp_su_is_link() { [ -L "$TMP_SU" ] && [ "$(readlink "$TMP_SU")" = "$SU_BIN" ]; }
tmp_su_is_copy() { [ -f "$TMP_SU" ] && [ ! -L "$TMP_SU" ] && cmp -s "$TMP_SU" "$SU_BIN"; }
tmp_su_link_atomic() {
  rm -f "$TMP_SU.rootbeer-new" 2>/dev/null
  ln -s "$SU_BIN" "$TMP_SU.rootbeer-new" 2>/dev/null || return 1
  mv -f "$TMP_SU.rootbeer-new" "$TMP_SU" 2>/dev/null || {
    rm -f "$TMP_SU.rootbeer-new" 2>/dev/null
    return 1
  }
}
ensure_tmp_su() {
  if [ -L "$TMP_SU" ]; then
    if tmp_su_is_link; then
      echo "tmp_su=kept"
    else
      echo "tmp_su=kept (foreign symlink $(readlink "$TMP_SU" 2>/dev/null))"
    fi
    return 0
  fi
  if [ -e "$TMP_SU" ]; then
    if tmp_su_is_copy; then
      if mv -f "$TMP_SU" "$TMP_SU.rootbeer-bak" 2>/dev/null && tmp_su_link_atomic; then
        echo "tmp_su=replaced (copy of Magisk su, backup kept)"
        return 0
      fi
      if [ -e "$TMP_SU.rootbeer-bak" ] && [ ! -e "$TMP_SU" ] &&
        mv -f "$TMP_SU.rootbeer-bak" "$TMP_SU" 2>/dev/null; then
        echo "tmp_su=restored (replace failed)"
      else
        echo "tmp_su=replace_failed"
      fi
      return 1
    fi
    echo "tmp_su=kept (foreign file)"
    return 0
  fi
  if tmp_su_link_atomic; then
    echo "tmp_su=created"
  else
    echo "tmp_su=create_failed"
    return 1
  fi
}
# END tmp-su rule
# Re-probe immediately before publishing: magiskd can restart between the
# earlier check and here, leaving a mirror that answers root but rejects the
# app UID through is_client(). Only then is the compatibility link safe.
LINK_SU_OK=no
if [ -n "${APPUID:-}" ]; then
  link_out=$(timeout -k 2 10 /data/local/tmp/asuid "$APPUID" /system/bin/su -c 'id -u' 2>&1)
  link_rc=$?
  link_out=$(printf '%s' "$link_out" | tr -d '\r')
  echo "app_uid_su_link=$link_out"
  echo "app_uid_su_link_rc=$link_rc"
  [ "$link_rc" -eq 0 ] && [ "$link_out" = 0 ] && LINK_SU_OK=yes
fi
if [ "${RB_PUBLISH_TMP_SU:-1}" != 1 ]; then
  echo "tmp_su=disabled (setting)"
elif [ "$FALLBACK" = magisk ] && [ "$LINK_SU_OK" = yes ]; then
  ensure_tmp_su
else
  echo "tmp_su=skipped (Magisk mirror not app-UID verified)"
fi

# --- LED permissions ---------------------------------------------------------
# /sys/class/leds/{red,green,blue}/brightness is owned by system:system with
# mode 0640. The current fake cred carries full capabilities,
# but drop to uid 1000 (which owns the files) for the chmod so the block still
# works on a capability-limited root. Root scripts such as the Rainbow LED
# module or an LED helper can then write the attributes. The vendor light HAL
# keeps its own open fds and is unaffected; mode is restored to 0640 by the
# kernel on the next boot.
if [ "${RB_RELAX_LEDS:-1}" = 1 ] && [ "$FALLBACK" = magisk ]; then
  for led in red green blue; do
    timeout -k 2 8 /data/local/tmp/asuid 1000 /system/bin/chmod 666 "/sys/class/leds/$led/brightness" 2>/dev/null ||
      timeout -k 2 8 /system/bin/su 1000 -c "chmod 666 /sys/class/leds/$led/brightness" 2>/dev/null
  done
  echo "led_perm=$(ls -l /sys/class/leds/red/brightness 2>/dev/null | awk '{print $1}')"
fi

# --- root supervisor ---------------------------------------------------------
# magiskd can die later (zygote restart, OOM), and a restarted daemon lives at
# a new inode, which invalidates the in-memory /system/bin/su mirror. A newly
# installed app also has no policy row and would block on the VR prompt that
# cannot render. The guard repairs all three for 12 hours without another run
# of the exploit. It only rebuilds the mirror while magiskd is alive.
if [ "${RB_ENABLE_GUARD:-1}" != 1 ]; then
  echo "daemon_guard=disabled (setting)"
elif [ "$DAEMON_STARTED" = yes ] || [ "$FALLBACK" = magisk ]; then
  # The APK pushes this asset as guard.sh (RootSession keeps the asset name).
  GUARD=/data/local/tmp/guard.sh
  GUARD_DUR=$(( ${RB_GUARD_HOURS:-12} * 3600 ))
  if [ -x "$GUARD" ]; then
    setsid "$GUARD" "$GUARD_DUR" >/dev/null 2>&1 < /dev/null &
    DAEMON_GUARD=yes
    echo "daemon_guard=started (${RB_GUARD_HOURS:-12}h)"
  else
    echo "daemon_guard=missing (asset not staged)"
  fi
fi

RESULT=/data/local/tmp/rootbeer_result
# Carry the payload's Zygisk runtime state forward for diagnostics.
ZYG_RESULT=""
if [ "$MAGISK_ATTEMPT" = yes ] && [ -n "${IONSTACK_PAYLOAD_RESULT:-}" ]; then
  ZYG_RESULT=$(grep -h '^sl_magisk_zygisk=' "$IONSTACK_PAYLOAD_RESULT" 2>/dev/null | tail -n 1)
fi
mgr=$(pm list packages 2>/dev/null | tr -d '\r' | sed -n 's/^package://p' |
  awk '$0 == "com.horizonx.magisk" { print; exit }')
[ -n "$mgr" ] || mgr=missing
{
  echo "ROOTBEER_RESULT=1"
  echo "payload_rc=$PAYLOAD_RC"
  echo "magiskd=$(pidof magiskd 2>/dev/null | awk '{print $1}')"
  echo "enforce=$(cat /sys/fs/selinux/enforce 2>/dev/null)"
  echo "su_path=$(test -e /system/bin/su && echo present || echo missing)"
  echo "root_backend=$FALLBACK"
  echo "tmp_su=$(ls -ld "$TMP_SU" 2>/dev/null | awk '{print $1, $NF}')"
  echo "daemon_sock=$DAEMON_SOCK"
  echo "daemon_start=$DAEMON_STARTED"
  echo "daemon_probe=$DAEMON_ROOT"
  echo "daemon_guard=$DAEMON_GUARD"
  echo "magisk_attempt=$MAGISK_ATTEMPT"
  echo "manager=$mgr"
  [ -n "$ZYG_RESULT" ] && echo "$ZYG_RESULT"
} > "$RESULT" 2>/dev/null
chmod 666 "$RESULT" 2>/dev/null
echo "result written: $RESULT"

# The final stage-2 callback decrements the packed word at selinux_state+0
# from 0x01010001 to 0x01010000 (enforcing byte cleared). It never restores
# enforcing. Re-check at the end so the final state is known to be permissive
# after every Magisk step. Restart zygote only when the framework is absent.
ENF_FINAL=$(cat /sys/fs/selinux/enforce 2>/dev/null)
if [ "$ENF_FINAL" != "0" ]; then
  echo "WARNING: SELinux enforce=$ENF_FINAL at session end; keeping it permissive"
  setenforce 0 2>&1 || true
  echo 0 > /sys/fs/selinux/enforce 2>/dev/null || true
  ENF_FINAL=$(cat /sys/fs/selinux/enforce 2>/dev/null)
fi
echo "enforce_final=$ENF_FINAL getenforce=$(getenforce 2>/dev/null)"
echo "enforce_final=$ENF_FINAL" >> "$RESULT" 2>/dev/null
if ! pidof system_server >/dev/null 2>&1; then
  echo "system_server absent after root; restarting zygote to restore the UI"
  setprop ctl.restart zygote 2>&1
  echo "zygote_restarted=1" >> "$RESULT" 2>/dev/null
  echo "zygote restart requested"
fi

echo "FINAL_ENFORCE=$(getenforce 2>/dev/null) raw=$(cat /sys/fs/selinux/enforce 2>/dev/null)"
echo SESSION_DONE
chmod 666 "$LOG" 2>/dev/null || true
