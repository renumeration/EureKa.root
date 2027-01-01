#!/system/bin/sh
# Rootbeer root supervisor.
#
# A runtime root session can lose its backends without a reboot:
#   - magiskd can die (zygote restart, Magisk upgrade, OOM);
#   - a restarted magiskd lives at a new inode, so the in-memory
#     /system/bin/su mirror keeps pointing at the old magisk64 and every
#     app-UID su call fails is_client();
#   - a newly installed app has no policy row, so its su request opens the
#     unrenderable VR prompt and blocks for 70 s.
#
# This guard is started by session.sh after a successful root. It runs for
# 12 hours by default and repairs those three conditions. It is deliberately
# conservative: it never touches system partitions, never restarts zygote and
# only rebuilds the /system/bin mirror when magiskd is alive and the mirror is
# demonstrably stale.
#
# Usage: guard.sh [duration_seconds] [interval_seconds]

set -u

DUR=${1:-43200}
IVL=${2:-45}
LOG=/data/local/tmp/rootbeer_guard.log
LOCK=/data/local/tmp/rootbeer_guard.pid
RBSU=/data/local/tmp/rb_su
RBD=/data/local/tmp/rb_daemon
SUBM=/data/local/tmp/submount
CLONE=/data/local/tmp/suclone
MAGISK64=/debug_ramdisk/magisk64
ADB64=/data/adb/magisk/magisk64
BB=/data/adb/magisk/busybox
MAGISKTMP=/debug_ramdisk
INTLROOT="$MAGISKTMP/.magisk"
BRIDGE_DIR=/system/bin/.hx
STAGE_MARK=/data/local/tmp/.hx_magisk_stage
SHIM=/data/local/tmp/librootbeer_su.so
BOOTSTRAP_GRACE=30
MAX_MAGISK_RESTARTS=5

log() { echo "[$(date '+%m-%d %H:%M:%S')] $*" >>"$LOG" 2>/dev/null; }

# The exploit's root session runs in u:r:kernel:s0. servicemanager cached
# enforcing=1 at boot and was never notified of the direct-memory SELinux
# toggle, so package-service lookups from kernel domain are refused even
# though the kernel is permissive. Magisk's su re-enters in u:r:magisk:s0,
# where the package service is allowed. Route pm through it when available.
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

# --- mount maintenance helpers ----------------------------------------------
mounted_at() {
  awk -v m="$1" '$2 == m { f=1 } END { exit !f }' /proc/mounts 2>/dev/null
}

mounted_tmpfs_at() {
  awk -v m="$1" '$2 == m && $3 == "tmpfs" { f=1 } END { exit !f }' /proc/mounts 2>/dev/null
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
  _g_se_ext=$(stat -c '%d' /system_ext 2>/dev/null)
  _g_se_bin=$(stat -c '%d' /system_ext/bin 2>/dev/null)
  [ -n "$_g_se_ext" ] && [ "$_g_se_ext" = "$_g_se_bin" ] || return 1
  [ -f /system_ext/bin/parfait ] || return 1
  [ -f /system_ext/bin/settingsserver ] || return 1
  for _g_se_n in su magisk magiskpolicy resetprop supolicy; do
    { [ -e "/system_ext/bin/$_g_se_n" ] || [ -L "/system_ext/bin/$_g_se_n" ]; } && return 1
  done
  return 0
}

init_ns_pid() {
  _g_ns_self=$(readlink /proc/self/ns/mnt 2>/dev/null)
  for _g_ns_p in 2 10 1; do
    [ -e "/proc/$_g_ns_p/ns/mnt" ] || continue
    _g_ns_v=$(readlink "/proc/$_g_ns_p/ns/mnt" 2>/dev/null)
    [ -n "$_g_ns_v" ] && [ "$_g_ns_v" != "$_g_ns_self" ] || continue
    echo "$_g_ns_p"
    return 0
  done
  return 1
}

make_debug_ramdisk_private() {
  [ -x "$BB" ] || return 1
  mounted_at "$MAGISKTMP" || return 1
  "$BB" mount --make-private "$MAGISKTMP" 2>/dev/null
}

# Remove every /system_ext/bin overlay copy across mount namespaces and verify
# the real ext4 directory (parfait/settingsserver, no su) is what remains.
repair_system_ext_bin() {
  [ -x "$BB" ] || return 0
  _g_rs_had=0
  _g_rs_i=0
  while [ "$_g_rs_i" -lt 4 ] && system_ext_overlay_in /proc/self/mounts; do
    _g_rs_had=1
    "$BB" umount -l /system_ext/bin 2>/dev/null || break
    _g_rs_i=$((_g_rs_i + 1))
  done
  if system_ext_overlay_in /proc/self/mounts; then
    log "WARNING: /system_ext/bin overlay still mounted in current namespace"
    return 1
  fi
  _g_rs_rounds=0
  while [ "$_g_rs_rounds" -lt 4 ]; do
    _g_rs_files=$("$BB" awk -v m=/system_ext/bin '$2 == m { print FILENAME }' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
    [ -n "$_g_rs_files" ] || break
    _g_rs_moved=0
    _g_rs_seen=" "
    for _g_rs_f in $_g_rs_files; do
      [ -r "$_g_rs_f" ] || continue
      system_ext_overlay_in "$_g_rs_f" || continue
      _g_rs_p=${_g_rs_f#/proc/}; _g_rs_p=${_g_rs_p%/mounts}
      case "$_g_rs_p" in ''|*[!0-9]*) continue ;; esac
      _g_rs_ns=$(readlink "/proc/$_g_rs_p/ns/mnt" 2>/dev/null) || continue
      case "$_g_rs_seen" in *" $_g_rs_ns "*) continue ;; esac
      _g_rs_seen="$_g_rs_seen$_g_rs_ns "
      if "$BB" nsenter -t "$_g_rs_p" -m -- "$BB" umount -l /system_ext/bin 2>/dev/null; then
        _g_rs_had=1
        _g_rs_moved=1
      fi
    done
    [ "$_g_rs_moved" = 1 ] || break
    _g_rs_rounds=$((_g_rs_rounds + 1))
  done
  _g_rs_files=$("$BB" awk -v m=/system_ext/bin '$2 == m { print FILENAME }' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
  if [ -n "$_g_rs_files" ]; then
    _g_rs_cnt=0
    _g_rs_seen=" "
    for _g_rs_f in $_g_rs_files; do
      _g_rs_p=${_g_rs_f#/proc/}; _g_rs_p=${_g_rs_p%/mounts}
      case "$_g_rs_p" in ''|*[!0-9]*) continue ;; esac
      _g_rs_ns=$(readlink "/proc/$_g_rs_p/ns/mnt" 2>/dev/null) || _g_rs_ns="pid:$_g_rs_p"
      case "$_g_rs_seen" in *" $_g_rs_ns "*) continue ;; esac
      _g_rs_seen="$_g_rs_seen$_g_rs_ns "
      _g_rs_cnt=$((_g_rs_cnt + 1))
    done
    log "WARNING: /system_ext/bin overlay remains in $_g_rs_cnt mount namespace(s)"
    return 1
  fi
  if ! system_ext_bin_real; then
    log "WARNING: /system_ext/bin does not look like the real system directory"
    return 1
  fi
  _g_rs_ip=$(init_ns_pid)
  if [ -n "$_g_rs_ip" ] && [ -d "/proc/$_g_rs_ip/root/system_ext/bin" ]; then
    if [ ! -f "/proc/$_g_rs_ip/root/system_ext/bin/parfait" ] \
        || [ ! -f "/proc/$_g_rs_ip/root/system_ext/bin/settingsserver" ] \
        || [ -e "/proc/$_g_rs_ip/root/system_ext/bin/su" ] \
        || [ -L "/proc/$_g_rs_ip/root/system_ext/bin/su" ]; then
      log "WARNING: /system_ext/bin unhealthy in pid $_g_rs_ip namespace"
      return 1
    fi
  fi
  for _g_rs_z in $(pidof zygote64 zygote 2>/dev/null); do
    [ -d "/proc/$_g_rs_z/root/system_ext/bin" ] || continue
    if [ ! -f "/proc/$_g_rs_z/root/system_ext/bin/parfait" ] \
        || [ ! -f "/proc/$_g_rs_z/root/system_ext/bin/settingsserver" ] \
        || [ -e "/proc/$_g_rs_z/root/system_ext/bin/su" ] \
        || [ -L "/proc/$_g_rs_z/root/system_ext/bin/su" ]; then
      log "WARNING: /system_ext/bin unhealthy in zygote $_g_rs_z namespace"
      return 1
    fi
  done
  if [ "$_g_rs_had" = 1 ]; then
    log "removed stale /system_ext/bin overlay; real ext4 directory restored"
  fi
  return 0
}

sweep_worker_here() {
  [ -x "$BB" ] || return 0
  _g_sw_prefix="$INTLROOT/worker"
  _g_sw_found=0
  _g_sw_n=0
  while [ "$_g_sw_n" -lt 64 ]; do
    _g_sw_mp=$("$BB" awk -v p="$_g_sw_prefix" '
      $5 == p || index($5, p "/") == 1 {
        if (length($5) > max) { max = length($5); line = $5 }
      }
      END { if (line != "") print line }
    ' /proc/self/mountinfo 2>/dev/null)
    [ -n "$_g_sw_mp" ] || break
    "$BB" umount -l "$_g_sw_mp" 2>/dev/null || break
    _g_sw_found=$((_g_sw_found + 1))
    _g_sw_n=$((_g_sw_n + 1))
  done
  if [ "$_g_sw_found" -gt 0 ]; then
    log "removed $_g_sw_found leaked worker mount(s) in current namespace"
  fi
  return 0
}

cleanup_stale_magisk_dirs() {
  for _g_cd_d in "$INTLROOT/proptarget" "$INTLROOT/propw"; do
    [ -e "$_g_cd_d" ] || [ -L "$_g_cd_d" ] || continue
    if mounted_at "$_g_cd_d"; then
      log "WARNING: unexpected mountpoint $_g_cd_d left in place"
    elif rm -rf "$_g_cd_d" 2>/dev/null; then
      log "removed leftover $_g_cd_d"
    fi
  done
  return 0
}

sweep_worker_leaks() {
  [ -x "$BB" ] || return 0
  sweep_worker_here
  _g_wl_prefix="$INTLROOT/worker"
  _g_wl_total=0
  _g_wl_rounds=0
  while [ "$_g_wl_rounds" -lt 6 ]; do
    _g_wl_files=$("$BB" awk -v p="$_g_wl_prefix" '
      $2 == p || index($2, p "/") == 1 { print FILENAME }
    ' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
    [ -n "$_g_wl_files" ] || break
    _g_wl_moved=0
    _g_wl_seen=" "
    for _g_wl_f in $_g_wl_files; do
      [ -r "$_g_wl_f" ] || continue
      _g_wl_p=${_g_wl_f#/proc/}; _g_wl_p=${_g_wl_p%/mounts}
      case "$_g_wl_p" in ''|*[!0-9]*) continue ;; esac
      _g_wl_ns=$(readlink "/proc/$_g_wl_p/ns/mnt" 2>/dev/null) || continue
      case "$_g_wl_seen" in *" $_g_wl_ns "*) continue ;; esac
      _g_wl_seen="$_g_wl_seen$_g_wl_ns "
      _g_wl_mp=$("$BB" awk -v p="$_g_wl_prefix" '
        $5 == p || index($5, p "/") == 1 {
          if (length($5) > max) { max = length($5); line = $5 }
        }
        END { if (line != "") print line }
      ' "/proc/$_g_wl_p/mountinfo" 2>/dev/null)
      [ -n "$_g_wl_mp" ] || continue
      if "$BB" nsenter -t "$_g_wl_p" -m -- "$BB" umount -l "$_g_wl_mp" 2>/dev/null; then
        _g_wl_total=$((_g_wl_total + 1))
        _g_wl_moved=1
      fi
    done
    [ "$_g_wl_moved" = 1 ] || break
    _g_wl_rounds=$((_g_wl_rounds + 1))
  done
  if [ "$_g_wl_total" -gt 0 ]; then
    log "removed $_g_wl_total leaked worker mount(s) from other namespaces"
  fi
  cleanup_stale_magisk_dirs
  return 0
}

# Print the major:minor device of the topmost Magisk tmpfs at $MAGISKTMP in
# this namespace, but only when it is a private root tmpfs named "magisk".
# The topmost mount is the one with no child mount at the same mountpoint in
# the parent chain; mount IDs are not monotonic with stacking order.
magisk_tmpfs_dev() {
  "$BB" awk -v m="$MAGISKTMP" '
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
  "$BB" awk -v m="$MAGISKTMP" '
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
  _g_lt_dev=$(magisk_tmpfs_dev)
  "$BB" awk -v m="$MAGISKTMP" -v wantdev="$_g_lt_dev" '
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
# mount in a peer namespace can propagate into our own mount, so this must only
# run when this namespace has no /debug_ramdisk mount that must survive.
sweep_debug_ramdisk_copies() {
  [ -x "$BB" ] || return 1
  _g_dc_self=$(readlink /proc/self/ns/mnt 2>/dev/null) || return 1
  _g_dc_total=0
  _g_dc_left_ns=0
  _g_dc_rounds=0
  while [ "$_g_dc_rounds" -lt 16 ]; do
    _g_dc_files=$("$BB" awk -v m="$MAGISKTMP" '
      $2 == m || index($2, m "/") == 1 { print FILENAME }
    ' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
    [ -n "$_g_dc_files" ] || break
    _g_dc_moved=0
    _g_dc_done_ns=" "
    for _g_dc_f in $_g_dc_files; do
      [ -r "$_g_dc_f" ] || continue
      _g_dc_p=${_g_dc_f#/proc/}; _g_dc_p=${_g_dc_p%/mounts}
      case "$_g_dc_p" in ''|*[!0-9]*) continue ;; esac
      _g_dc_ns=$(readlink "/proc/$_g_dc_p/ns/mnt" 2>/dev/null) || continue
      [ "$_g_dc_ns" != "$_g_dc_self" ] || continue
      case "$_g_dc_done_ns" in *" $_g_dc_ns "*) continue ;; esac
      debug_ramdisk_leak_in "/proc/$_g_dc_p/mountinfo" || continue
      _g_dc_mp=$("$BB" awk -v m="$MAGISKTMP" '
        $5 == m || index($5, m "/") == 1 {
          if (length($5) > max) { max = length($5); line = $5 }
        }
        END { if (line != "") print line }
      ' "/proc/$_g_dc_p/mountinfo" 2>/dev/null)
      [ -n "$_g_dc_mp" ] || continue
      if "$BB" nsenter -t "$_g_dc_p" -m -- "$BB" umount -l "$_g_dc_mp" 2>/dev/null; then
        _g_dc_total=$((_g_dc_total + 1))
        _g_dc_moved=1
        _g_dc_done_ns="$_g_dc_done_ns$_g_dc_ns "
      fi
    done
    [ "$_g_dc_moved" = 1 ] || break
    _g_dc_rounds=$((_g_dc_rounds + 1))
  done
  _g_dc_left=$("$BB" awk -v m="$MAGISKTMP" '
    $2 == m || index($2, m "/") == 1 { print FILENAME }
  ' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
  if [ -n "$_g_dc_left" ]; then
    _g_dc_seen=" "
    for _g_dc_f in $_g_dc_left; do
      [ -r "$_g_dc_f" ] || continue
      _g_dc_p=${_g_dc_f#/proc/}; _g_dc_p=${_g_dc_p%/mounts}
      case "$_g_dc_p" in ''|*[!0-9]*) continue ;; esac
      _g_dc_ns=$(readlink "/proc/$_g_dc_p/ns/mnt" 2>/dev/null) || continue
      [ "$_g_dc_ns" != "$_g_dc_self" ] || continue
      case "$_g_dc_seen" in *" $_g_dc_ns "*) continue ;; esac
      _g_dc_seen="$_g_dc_seen$_g_dc_ns "
      if debug_ramdisk_leak_in "/proc/$_g_dc_p/mountinfo"; then
        _g_dc_left_ns=$((_g_dc_left_ns + 1))
      fi
    done
  fi
  if [ "$_g_dc_total" -gt 0 ]; then
    log "removed $_g_dc_total propagated $MAGISKTMP mount(s)"
  fi
  if [ "$_g_dc_left_ns" -gt 0 ]; then
    log "WARNING: $MAGISKTMP tmpfs/child mount still visible in $_g_dc_left_ns other mount namespace(s)"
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
  _g_dp_why=""
  if ! debug_ramdisk_self_ok; then
    _g_dp_why="self-top-not-private-tmpfs-or-shared-mount"
    return 1
  fi
  _g_dp_self=$(readlink /proc/self/ns/mnt 2>/dev/null) || return 1
  _g_dp_files=$("$BB" awk -v m="$MAGISKTMP" '
    $2 == m || index($2, m "/") == 1 { print FILENAME }
  ' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
  for _g_dp_f in $_g_dp_files; do
    [ -r "$_g_dp_f" ] || continue
    _g_dp_p=${_g_dp_f#/proc/}; _g_dp_p=${_g_dp_p%/mounts}
    case "$_g_dp_p" in ''|*[!0-9]*) continue ;; esac
    _g_dp_ns=$(readlink "/proc/$_g_dp_p/ns/mnt" 2>/dev/null) || continue
    [ "$_g_dp_ns" = "$_g_dp_self" ] && continue
    if debug_ramdisk_leak_in "/proc/$_g_dp_p/mountinfo"; then
      _g_dp_why="other-ns pid=$_g_dp_p ns=$_g_dp_ns"
      return 1
    fi
  done
  return 0
}

# --- /debug_ramdisk namespace bridge -----------------------------------------
# magiskd and this init/shell namespace see the Magisk tmpfs at /debug_ramdisk,
# while isolated zygote/app namespaces only see the underlying empty ext4
# directory. The guard keeps a private root tmpfs bind of the live Magisk
# superblock in every isolated zygote namespace so app-UID clients can open
# /debug_ramdisk/.magisk/device/socket. The shared /system/bin tmpfs mirror is
# used as a temporary propagation bridge; /system/bin/.hx is removed again.

# Print one isolated zygote PID per distinct non-init mount namespace.
isolated_zygote_pids() {
  _g_siz_self=$(readlink /proc/self/ns/mnt 2>/dev/null)
  _g_siz_seen=" "
  for _g_siz_name in zygote64 zygote app_zygote; do
    for _g_siz_p in $(pidof "$_g_siz_name" 2>/dev/null); do
      case "$_g_siz_p" in ''|*[!0-9]*) continue ;; esac
      [ -r "/proc/$_g_siz_p/ns/mnt" ] || continue
      _g_siz_ns=$(readlink "/proc/$_g_siz_p/ns/mnt" 2>/dev/null) || continue
      [ -n "$_g_siz_ns" ] && [ "$_g_siz_ns" != "$_g_siz_self" ] || continue
      case "$_g_siz_seen" in *" $_g_siz_ns "*) continue ;; esac
      _g_siz_seen="$_g_siz_seen$_g_siz_ns "
      echo "$_g_siz_p"
    done
  done
}

# Print one PID per distinct non-init mount namespace that belongs to a user
# app (uid 10000-19999). Apps already running when a zygote is bridged keep
# their old mount namespace, so they need the /debug_ramdisk bind applied
# directly; otherwise /system/bin/su is visible but the daemon socket is ENOENT.
isolated_app_pids() {
  _g_sia_self=$(readlink /proc/self/ns/mnt 2>/dev/null)
  _g_sia_seen=" "
  _g_sia_pids=$("$BB" awk '
    /^Uid:/ {
      if ($2 >= 10000 && $2 <= 19999) {
        split(FILENAME, a, "/")
        print a[3]
      }
    }
  ' /proc/[0-9]*/status 2>/dev/null)
  for _g_sia_p in $_g_sia_pids; do
    case "$_g_sia_p" in ''|*[!0-9]*) continue ;; esac
    [ -r "/proc/$_g_sia_p/ns/mnt" ] || continue
    _g_sia_ns=$(readlink "/proc/$_g_sia_p/ns/mnt" 2>/dev/null) || continue
    [ -n "$_g_sia_ns" ] && [ "$_g_sia_ns" != "$_g_sia_self" ] || continue
    case "$_g_sia_seen" in *" $_g_sia_ns "*) continue ;; esac
    _g_sia_seen="$_g_sia_seen$_g_sia_ns "
    echo "$_g_sia_p"
  done
}

# Every namespace that needs the private /debug_ramdisk socket bridge: isolated
# zygotes (so apps they spawn inherit it) and already-running app processes.
bridge_target_pids() {
  _g_bt_self=$(readlink /proc/self/ns/mnt 2>/dev/null)
  _g_bt_seen=" "
  for _g_bt_p in $(isolated_zygote_pids) $(isolated_app_pids); do
    case "$_g_bt_p" in ''|*[!0-9]*) continue ;; esac
    [ -r "/proc/$_g_bt_p/ns/mnt" ] || continue
    _g_bt_ns=$(readlink "/proc/$_g_bt_p/ns/mnt" 2>/dev/null) || continue
    [ -n "$_g_bt_ns" ] && [ "$_g_bt_ns" != "$_g_bt_self" ] || continue
    case "$_g_bt_seen" in *" $_g_bt_ns "*) continue ;; esac
    _g_bt_seen="$_g_bt_seen$_g_bt_ns "
    echo "$_g_bt_p"
  done
}

# True when $BRIDGE_DIR has a mount in the given namespace ("self" or a PID).
# With an empty device argument any mount matches; otherwise only a root tmpfs
# of the wanted device.
bridge_mount_in_pid() {
  _g_sbm_p=$1
  _g_sbm_want=${2:-}
  if [ "$_g_sbm_p" = self ]; then
    _g_sbm_file=/proc/self/mountinfo
  else
    _g_sbm_file=/proc/$_g_sbm_p/mountinfo
  fi
  "$BB" awk -v d="$BRIDGE_DIR" -v wantdev="$_g_sbm_want" '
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
  ' "$_g_sbm_file" 2>/dev/null
}

# True when a zygote namespace has exactly one topmost private root Magisk
# tmpfs bind at /debug_ramdisk, no child mounts, and a reachable daemon socket.
zygote_bridge_valid() {
  _g_sbv_p=$1
  _g_sbv_dev=$2
  case "$_g_sbv_p" in ''|*[!0-9]*) return 1 ;; esac
  [ -n "$_g_sbv_dev" ] || return 1
  [ -S "/proc/$_g_sbv_p/root$MAGISKTMP/.magisk/device/socket" ] || return 1
  "$BB" awk -v m="$MAGISKTMP" -v wantdev="$_g_sbv_dev" '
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
  ' "/proc/$_g_sbv_p/mountinfo" 2>/dev/null
}

# True when the in-memory /system/bin mirror is a single shared tmpfs layer
# with both magisk and su present, so mounts under it propagate to slaves.
system_bin_mirror_shared() {
  [ -x "$BB" ] || return 1
  mounted_tmpfs_at /system/bin || return 1
  [ "$(tmpfs_mount_count /proc/mounts)" = 1 ] || return 1
  [ -e /system/bin/magisk ] && [ -e /system/bin/su ] || return 1
  "$BB" awk -v m=/system/bin '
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
  _g_sba_n=0
  while bridge_mount_in_pid self "" && [ "$_g_sba_n" -lt 8 ]; do
    "$BB" umount -l "$BRIDGE_DIR" 2>/dev/null || break
    _g_sba_n=$((_g_sba_n + 1))
  done
  bridge_mount_in_pid self "" && return 1
  # Find any other mount namespace that still carries a propagated copy.
  _g_sba_self=$(readlink /proc/self/ns/mnt 2>/dev/null) || _g_sba_self=""
  _g_sba_seen=" "
  _g_sba_files=$("$BB" awk -v d="$BRIDGE_DIR" '$2 == d { print FILENAME }' /proc/[0-9]*/mounts 2>/dev/null | sort -u)
  for _g_sba_f in $_g_sba_files; do
    [ -r "$_g_sba_f" ] || continue
    _g_sba_p=${_g_sba_f#/proc/}; _g_sba_p=${_g_sba_p%/mounts}
    case "$_g_sba_p" in ''|*[!0-9]*) continue ;; esac
    _g_sba_ns=$(readlink "/proc/$_g_sba_p/ns/mnt" 2>/dev/null) || continue
    [ "$_g_sba_ns" != "$_g_sba_self" ] || continue
    case "$_g_sba_seen" in *" $_g_sba_ns "*) continue ;; esac
    _g_sba_seen="$_g_sba_seen$_g_sba_ns "
    _g_sba_n=0
    while bridge_mount_in_pid "$_g_sba_p" "" && [ "$_g_sba_n" -lt 8 ]; do
      "$BB" nsenter -t "$_g_sba_p" -m -- "$BB" umount -l "$BRIDGE_DIR" 2>/dev/null || break
      _g_sba_n=$((_g_sba_n + 1))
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
  _g_sba_left=$("$BB" awk -v d="$BRIDGE_DIR" '$2 == d { print FILENAME; exit }' /proc/[0-9]*/mounts 2>/dev/null)
  [ -z "$_g_sba_left" ] || return 1
  for _g_sba_p in $(bridge_target_pids); do
    bridge_mount_in_pid "$_g_sba_p" "" && return 1
  done
  return 0
}

# True when local /debug_ramdisk is clean/private and every isolated zygote and
# running app namespace already carries the private bridge for the current
# Magisk tmpfs superblock.
debug_ramdisk_bridge_ok() {
  [ -x "$BB" ] || return 1
  _g_sbk_dev=$(magisk_tmpfs_dev)
  [ -n "$_g_sbk_dev" ] || return 1
  debug_ramdisk_self_ok || return 1
  [ -S "$MAGISKTMP/.magisk/device/socket" ] || return 1
  for _g_sbk_p in $(isolated_zygote_pids); do
    zygote_bridge_valid "$_g_sbk_p" "$_g_sbk_dev" || return 1
  done
  # Running apps need the daemon socket, not necessarily a fully revalidated
  # mount tree. Keep the steady-state check cheap: if an app's namespace lacks
  # the socket, install_debug_ramdisk_bridge applies the same private bind and
  # then runs the full validation.
  for _g_sbk_p in $(isolated_app_pids); do
    [ -S "/proc/$_g_sbk_p/root$MAGISKTMP/.magisk/device/socket" ] || return 1
  done
  return 0
}

# Idempotently install/refresh the private root tmpfs bind in every isolated
# zygote and running app namespace. Sets _g_sbr_total/_g_sbr_ok/_g_sbr_changed/_g_sbr_why.
install_debug_ramdisk_bridge() {
  _g_sbr_total=0; _g_sbr_ok=0; _g_sbr_changed=0; _g_sbr_why=""
  [ -x "$BB" ] || { _g_sbr_why="busybox-missing"; return 1; }
  _g_sbr_dev=$(magisk_tmpfs_dev)
  [ -n "$_g_sbr_dev" ] || { _g_sbr_why="local-magisk-tmpfs-not-private"; return 1; }
  [ -S "$MAGISKTMP/.magisk/device/socket" ] || { _g_sbr_why="local-magisk-socket-missing"; return 1; }
  debug_ramdisk_self_ok || { _g_sbr_why="local-debug-ramdisk-not-clean"; return 1; }
  system_bin_mirror_shared || { _g_sbr_why="system-bin-mirror-not-shared"; return 1; }
  cleanup_bridge_artifacts || { _g_sbr_why="stale-bridge-cleanup-failed"; return 1; }
  _g_sbr_pids=$(bridge_target_pids)
  [ -n "$_g_sbr_pids" ] || return 0
  _g_sbr_need=0
  for _g_sbr_p in $_g_sbr_pids; do
    _g_sbr_total=$((_g_sbr_total + 1))
    zygote_bridge_valid "$_g_sbr_p" "$_g_sbr_dev" || _g_sbr_need=1
  done
  if [ "$_g_sbr_need" = 0 ]; then
    _g_sbr_ok=$_g_sbr_total
    return 0
  fi
  mkdir "$BRIDGE_DIR" 2>/dev/null || { _g_sbr_why="bridge-dir-create-failed"; return 1; }
  chmod 0755 "$BRIDGE_DIR" 2>/dev/null || true
  if ! "$BB" mount --bind "$MAGISKTMP" "$BRIDGE_DIR" 2>/dev/null; then
    cleanup_bridge_artifacts
    _g_sbr_why="bridge-bind-failed"
    return 1
  fi
  for _g_sbr_p in $_g_sbr_pids; do
    if zygote_bridge_valid "$_g_sbr_p" "$_g_sbr_dev"; then
      _g_sbr_ok=$((_g_sbr_ok + 1))
      continue
    fi
    _g_sbr_visible=0
    _g_sbr_wait=0
    while [ "$_g_sbr_wait" -lt 20 ]; do
      if bridge_mount_in_pid "$_g_sbr_p" "$_g_sbr_dev"; then
        _g_sbr_visible=1
        break
      fi
      sleep 0.05 2>/dev/null || sleep 1
      _g_sbr_wait=$((_g_sbr_wait + 1))
    done
    if [ "$_g_sbr_visible" != 1 ]; then
      _g_sbr_why="bridge-not-visible-pid-$_g_sbr_p"
      continue
    fi
    # Remove any leaked child mounts beneath /debug_ramdisk first.
    _g_sbr_loop=0
    while [ "$_g_sbr_loop" -lt 16 ]; do
      _g_sbr_child=$("$BB" awk -v m="$MAGISKTMP" '
        index($5, m "/") == 1 {
          if (length($5) > max) { max = length($5); line = $5 }
        }
        END { if (line != "") print line }
      ' "/proc/$_g_sbr_p/mountinfo" 2>/dev/null)
      [ -n "$_g_sbr_child" ] || break
      "$BB" nsenter -t "$_g_sbr_p" -m -- "$BB" umount -l "$_g_sbr_child" 2>/dev/null || break
      _g_sbr_loop=$((_g_sbr_loop + 1))
    done
    # Drop stale or shared topmost tmpfs layers, preserving the base mount.
    _g_sbr_loop=0
    while [ "$_g_sbr_loop" -lt 8 ]; do
      _g_sbr_topfs=$("$BB" awk -v m="$MAGISKTMP" '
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
      ' "/proc/$_g_sbr_p/mountinfo" 2>/dev/null)
      [ "$_g_sbr_topfs" = tmpfs ] || break
      "$BB" nsenter -t "$_g_sbr_p" -m -- "$BB" umount -l "$MAGISKTMP" 2>/dev/null || break
      _g_sbr_loop=$((_g_sbr_loop + 1))
    done
    if "$BB" nsenter -t "$_g_sbr_p" -m -- "$BB" mount --bind "$BRIDGE_DIR" "$MAGISKTMP" 2>/dev/null; then
      "$BB" nsenter -t "$_g_sbr_p" -m -- "$BB" mount --make-private "$MAGISKTMP" 2>/dev/null || true
      _g_sbr_changed=$((_g_sbr_changed + 1))
    fi
    if zygote_bridge_valid "$_g_sbr_p" "$_g_sbr_dev"; then
      _g_sbr_ok=$((_g_sbr_ok + 1))
    else
      [ -n "$_g_sbr_why" ] || _g_sbr_why="pid-$_g_sbr_p-not-configured"
    fi
  done
  if ! cleanup_bridge_artifacts; then
    [ -n "$_g_sbr_why" ] || _g_sbr_why="bridge-cleanup-failed"
    return 1
  fi
  _g_sbr_pids=$(bridge_target_pids)
  _g_sbr_total=0
  _g_sbr_final=0
  for _g_sbr_p in $_g_sbr_pids; do
    _g_sbr_total=$((_g_sbr_total + 1))
    zygote_bridge_valid "$_g_sbr_p" "$_g_sbr_dev" && _g_sbr_final=$((_g_sbr_final + 1))
  done
  _g_sbr_ok=$_g_sbr_final
  if [ "$_g_sbr_final" != "$_g_sbr_total" ]; then
    [ -n "$_g_sbr_why" ] || _g_sbr_why="final-zygote-validation-failed"
    return 1
  fi
  return 0
}

# The payload writes a fresh timestamp before post-fs-data and removes it after
# cleanup. A fresh marker means a boot stage is in flight; the guard must not
# unmount system_ext/bin, sweep worker mounts, or kill/restart magiskd.
stage_active() {
  [ -f "$STAGE_MARK" ] || return 1
  _g_st_ts=$(cat "$STAGE_MARK" 2>/dev/null | tr -d '\r\n')
  case "$_g_st_ts" in ''|*[!0-9]*) return 1 ;; esac
  _g_st_age=$(( $(date +%s) - _g_st_ts ))
  [ "$_g_st_age" -ge 0 ] && [ "$_g_st_age" -lt 300 ]
}

# Verify the /system/bin tmpfs mirror exists in this namespace and propagated
# to the kernel-thread namespace and every zygote namespace at the running
# magiskd inode.
# Count with BusyBox from /data so teardown checks still work while a
# placeholder tmpfs exposes non-executable files in /system/bin.
tmpfs_mount_count() {
  if [ -x "$BB" ]; then
    "$BB" awk -v m=/system/bin '$2 == m && $3 == "tmpfs" { n++ } END { print n + 0 }' "$1" 2>/dev/null
  else
    awk -v m=/system/bin '$2 == m && $3 == "tmpfs" { n++ } END { print n + 0 }' "$1" 2>/dev/null
  fi
}

# Detach every stacked /system/bin tmpfs layer before a rebuild; a leftover
# mirror layer makes the builder see a stale `su` bind and abort with EEXIST.
# One rollback can collapse several peer layers and leave a placeholder tmpfs
# behind, so keep going (without /system/bin tools) until no tmpfs remains and
# only clean/rebuild the clone once the real /system/bin works again.
detach_system_bin_mirror() {
  _g_dsb=0
  while :; do
    _g_dsb_left=$(tmpfs_mount_count /proc/mounts)
    case "$_g_dsb_left" in ''|*[!0-9]*) _g_dsb_left=1 ;; esac
    [ "$_g_dsb_left" -gt 0 ] || break
    [ "$_g_dsb" -lt 64 ] || break
    "$SUBM" rollback "$CLONE" >/dev/null 2>&1 || break
    _g_dsb=$((_g_dsb + 1))
  done
  _g_dsb_left=$(tmpfs_mount_count /proc/mounts)
  case "$_g_dsb_left" in ''|*[!0-9]*) _g_dsb_left=1 ;; esac
  if [ "$_g_dsb_left" -gt 0 ]; then
    log "WARNING: /system/bin still has $_g_dsb_left tmpfs mirror layer(s)"
    return 1
  fi
  if ! /system/bin/sh -c 'exit 0' >/dev/null 2>&1; then
    log "WARNING: real /system/bin is not executable after mirror teardown"
    return 1
  fi
  [ "$_g_dsb" -gt 0 ] && log "detached $_g_dsb stale /system/bin mirror layer(s)"
  return 0
}

mirror_propagation_ok() {
  _g_mp_d=$1
  mounted_tmpfs_at /system/bin || return 1
  [ "$(tmpfs_mount_count /proc/mounts)" = 1 ] || return 1
  [ -e /system/bin/magisk ] && [ -e /system/bin/su ] || return 1
  [ "$(stat -Lc '%d:%i' /system/bin/magisk 2>/dev/null)" = "$_g_mp_d" ] || return 1
  [ "$(stat -Lc '%d:%i' /system/bin/su 2>/dev/null)" = "$_g_mp_d" ] || return 1
  _g_mp_ip=$(init_ns_pid)
  if [ -n "$_g_mp_ip" ]; then
    [ -d "/proc/$_g_mp_ip/root/system/bin" ] || return 1
    [ "$(tmpfs_mount_count "/proc/$_g_mp_ip/mounts")" = 1 ] || return 1
    [ "$(stat -Lc '%d:%i' "/proc/$_g_mp_ip/root/system/bin/magisk" 2>/dev/null)" = "$_g_mp_d" ] || return 1
    [ -e "/proc/$_g_mp_ip/root/system/bin/su" ] || return 1
  fi
  _g_mp_zseen=" "
  for _g_mp_z in $(pidof zygote64 zygote 2>/dev/null); do
    case "$_g_mp_zseen" in *" $_g_mp_z "*) continue ;; esac
    _g_mp_zseen="$_g_mp_zseen$_g_mp_z "
    [ -d "/proc/$_g_mp_z/root/system/bin" ] || continue
    [ "$(tmpfs_mount_count "/proc/$_g_mp_z/mounts")" = 1 ] || return 1
    [ "$(stat -Lc '%d:%i' "/proc/$_g_mp_z/root/system/bin/magisk" 2>/dev/null)" = "$_g_mp_d" ] || return 1
    [ -e "/proc/$_g_mp_z/root/system/bin/su" ] || return 1
  done
  return 0
}

run_mount_maintenance() {
  stage_active && return 0
  [ -x "$BB" ] || return 0
  if mounted_tmpfs_at "$MAGISKTMP" && ! mount_is_private "$MAGISKTMP"; then
    if make_debug_ramdisk_private; then
      log "made /debug_ramdisk private"
    else
      log "WARNING: could not make /debug_ramdisk private"
    fi
  fi
  repair_system_ext_bin || true
  sweep_worker_leaks || true
  # Never run the cross-namespace sweep while our own /debug_ramdisk tmpfs
  # exists: unmount propagation from a shared peer root would take our mount
  # down with it. Only stale leftover leaks with no local mount are swept.
  if ! mounted_tmpfs_at "$MAGISKTMP"; then
    sweep_debug_ramdisk_copies || true
  fi
  if mounted_tmpfs_at "$MAGISKTMP" && ! debug_ramdisk_privacy_ok; then
    log "WARNING: /debug_ramdisk privacy check failed ($_g_dp_why)"
  fi
  return 0
}

# Keep the /debug_ramdisk bridge healthy. The fast path only inspects mount
# tables; an install is attempted when a zygote is missing/restarted or the
# Magisk tmpfs superblock changes. Failed attempts and repeated warnings are
# throttled unless the zygote/device topology changed.
bridge_maintenance() {
  _g_bm_force=${1:-0}
  stage_active && return 0
  [ -x "$BB" ] || return 0
  [ -n "$(magiskd_pid)" ] || return 0
  [ -S "$MAGISKTMP/.magisk/device/socket" ] || return 0
  if debug_ramdisk_bridge_ok; then
    if [ "$bridge_state" != ok ]; then
      log "debug_ramdisk bridge healthy"
    fi
    bridge_state=ok
    bridge_fail_reason=""
    bridge_next_try=0
    return 0
  fi
  # The bridge needs the shared /system/bin mirror to propagate its helper
  # mount into zygote namespaces. Before the mirror exists, wait quietly for it
  # instead of recording a failed install and throttling the first real try.
  system_bin_mirror_shared || return 0
  _g_bm_sig="dev=$(magisk_tmpfs_dev)"
  for _g_bm_z in $(bridge_target_pids); do
    _g_bm_sig="$_g_bm_sig ${_g_bm_z}:$(readlink "/proc/$_g_bm_z/ns/mnt" 2>/dev/null)"
  done
  _g_bm_now=$(date +%s)
  if [ "$_g_bm_force" != 1 ] && [ "$_g_bm_sig" = "$bridge_topology_sig" ] \
      && [ "$_g_bm_now" -lt "$bridge_next_try" ]; then
    return 0
  fi
  if install_debug_ramdisk_bridge; then
    log "debug_ramdisk bridge ready (targets=$_g_sbr_ok/$_g_sbr_total changed=$_g_sbr_changed) $_g_bm_sig"
    bridge_state=ok
    bridge_fail_reason=""
    bridge_next_try=0
    bridge_topology_sig=$_g_bm_sig
    bridge_last_log=$_g_bm_now
  else
    _g_bm_reason="${_g_sbr_why:-unknown}:$_g_sbr_ok/$_g_sbr_total"
    if [ "$bridge_state" != fail ] || [ "$bridge_fail_reason" != "$_g_bm_reason" ] \
        || [ "$_g_bm_sig" != "$bridge_topology_sig" ] \
        || [ $((_g_bm_now - bridge_last_log)) -ge 300 ]; then
      log "WARNING: debug_ramdisk bridge incomplete ($_g_bm_reason changed=$_g_sbr_changed) $_g_bm_sig"
      bridge_last_log=$_g_bm_now
    fi
    bridge_state=fail
    bridge_fail_reason=$_g_bm_reason
    bridge_topology_sig=$_g_bm_sig
    bridge_next_try=$((_g_bm_now + 60))
  fi
  return 0
}

# --- single instance ---------------------------------------------------------
# A stale lock from a previous boot can name a PID that now belongs to another
# process, so only trust the PID while the lock is fresh (updated every tick).
if [ -f "$LOCK" ]; then
  old=$(cat "$LOCK" 2>/dev/null)
  age=$(( $(date +%s) - $(stat -c %Y "$LOCK" 2>/dev/null || echo 0) ))
  case "$old" in
    ''|*[!0-9]*) : ;;
    *)
      # A PID from a previous boot can be reused. Only defer when the live
      # process is actually this guard.
      if [ "$age" -lt 300 ] && kill -0 "$old" 2>/dev/null; then
        if tr '\0' ' ' <"/proc/$old/cmdline" 2>/dev/null | grep -q 'guard.sh'; then
          exit 0
        fi
      fi
      ;;
  esac
fi
echo $$ >"$LOCK" 2>/dev/null
chmod 666 "$LOCK" 2>/dev/null

# Keep the log bounded so a long session cannot fill /data.
sz=$(wc -c <"$LOG" 2>/dev/null || echo 0)
if [ "${sz:-0}" -gt 262144 ]; then
  tail -c 131072 "$LOG" >"$LOG.tmp" 2>/dev/null && mv -f "$LOG.tmp" "$LOG" 2>/dev/null
fi
touch "$LOG" 2>/dev/null
chmod 666 "$LOG" 2>/dev/null

magisk64_bin() {
  if [ -x "$MAGISK64" ]; then
    echo "$MAGISK64"
  elif [ -x "$ADB64" ]; then
    echo "$ADB64"
  fi
}

magiskd_pid() { pidof magiskd 2>/dev/null | awk '{print $1}'; }

daemon_ok() { timeout -k 2 3 "$RBSU" -c 'id -u' 2>/dev/null | grep -qx 0; }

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

# Magisk's log/DB path can end up mode 0000 after a crash. The current fake
# cred carries full capabilities, but a capability-limited root still needs
# the owner bits restored before the daemon can read or write the DB.
repair_db_perms() {
  for f in /data/adb/magisk.db /data/adb/magisk.db-journal \
           /data/adb/magisk.db-wal /data/adb/magisk.db-shm; do
    [ -e "$f" ] && chmod 600 "$f" 2>/dev/null
  done
}

start_daemon() {
  [ -x "$RBD" ] || return 1
  LD_PRELOAD= timeout -k 2 10 setsid "$RBD" >>/data/local/tmp/rootbeer_daemon.log 2>&1 </dev/null
  i=0
  while [ "$i" -lt 8 ]; do
    daemon_ok && return 0
    sleep 0.25 2>/dev/null || sleep 1
    i=$((i + 1))
  done
  return 1
}

start_magiskd() {
  [ -n "$(magiskd_pid)" ] && return 0
  stage_active && return 1
  [ "$(cat /sys/fs/selinux/enforce 2>/dev/null)" = 0 ] || return 1
  bin=$(magisk64_bin)
  [ -n "$bin" ] || return 1
  repair_db_perms
  if mounted_at "$MAGISKTMP" && ! mount_is_private "$MAGISKTMP"; then
    make_debug_ramdisk_private 2>/dev/null || true
  fi
  if [ -f /data/adb/magisk/stub.apk ] && [ ! -f /debug_ramdisk/stub.apk ]; then
    cp -af /data/adb/magisk/stub.apk /debug_ramdisk/stub.apk 2>/dev/null
    chmod 644 /debug_ramdisk/stub.apk 2>/dev/null
  fi
  if [ -f "$SHIM" ] && [ -r "$SHIM" ]; then
    export LD_PRELOAD="$SHIM"
  fi
  timeout -k 2 20 "$bin" --daemon >>"$LOG" 2>&1
  unset LD_PRELOAD
  i=0
  while [ "$i" -lt 30 ]; do
    [ -n "$(magiskd_pid)" ] && return 0
    sleep 0.2 2>/dev/null || sleep 1
    i=$((i + 1))
  done
  # A clean exit with no daemon is still a failed restart; retry next tick.
  return 1
}

# `magisk --sqlite` exits 0 even when SQLite rejects the write, so an INSERT's
# status proves nothing. Verify persistence by reading a per-run token back;
# only an exact match means policy grants can stick. The sentinel is removed
# afterward so it never becomes a visible setting.
magisk_db_writable() {
  bin=$(magisk64_bin)
  [ -n "$bin" ] || return 1
  repair_db_perms
  _g_dbv="$(( $(date +%s) * 1000 + ($$ % 1000) ))"
  timeout -k 2 8 "$bin" --sqlite \
    "INSERT OR REPLACE INTO settings(key,value) VALUES('rootbeer_health','$_g_dbv')" \
    >/dev/null 2>&1
  _g_dbr=$(timeout -k 2 8 "$bin" --sqlite \
    "SELECT value FROM settings WHERE key='rootbeer_health'" 2>/dev/null |
    sed -n 's/^value=//p' | head -n 1)
  timeout -k 2 8 "$bin" --sqlite \
    "DELETE FROM settings WHERE key='rootbeer_health'" >/dev/null 2>&1
  [ -n "$_g_dbr" ] && [ "$_g_dbr" = "$_g_dbv" ]
}

# A live PID is not a working daemon. A magiskd that is deadlocked in its
# prompt/FIFO path or holds a read-only 0000 magisk.db handle still owns the
# PID and answers SELECTs. Return 2 when the DB write round-trip does not
# persist so the caller can restart magiskd immediately.
magisk_healthy() {
  bin=$(magisk64_bin)
  [ -n "$bin" ] || return 1
  magisk_db_writable || return 2
  return 0
}

# A mirror is only usable when magiskd is alive, /system/bin is a tmpfs mirror,
# magisk and su are the exact running inode (Magisk's is_client check), the
# mount propagated to the kernel-thread and zygote namespaces, and root su
# answers.
mirror_ok() {
  _g_mo_mp=$(magiskd_pid)
  [ -n "$_g_mo_mp" ] || return 1
  mounted_tmpfs_at /system/bin || return 1
  [ -e /system/bin/magisk ] && [ -e /system/bin/su ] || return 1
  _g_mo_b=$(stat -Lc '%d:%i' "/proc/$_g_mo_mp/exe" 2>/dev/null)
  [ -n "$_g_mo_b" ] || return 1
  [ "$(stat -Lc '%d:%i' /system/bin/magisk 2>/dev/null)" = "$_g_mo_b" ] || return 1
  [ "$(stat -Lc '%d:%i' /system/bin/su 2>/dev/null)" = "$_g_mo_b" ] || return 1
  mirror_propagation_ok "$_g_mo_b" || return 1
  timeout -k 2 6 /system/bin/su -c 'id -u' 2>/dev/null | grep -qx 0
}

# mirror_ok proves root su answers; probe the kind of caller an app uses.
# The HorizonX Magisk manager is installed by the payload on every flow, so
# it works as the app-UID test subject without any unrelated app present.
app_su_ok() {
  own=$(pm list packages -U com.horizonx.magisk 2>/dev/null |
    sed -n 's/.*uid:\([0-9]*\).*/\1/p' | head -n 1)
  [ -n "$own" ] || return 1
  timeout -k 2 8 /data/local/tmp/asuid "$own" /system/bin/su -c 'id -u' \
    2>/dev/null | grep -qx 0
}

rebuild_mirror() {
  [ -x "$SUBM" ] || return 1
  [ -n "$(magiskd_pid)" ] || return 1
  stage_active && return 1
  _g_rm_bin=$(magisk64_bin)
  [ -n "$_g_rm_bin" ] || return 1
  # Repair mount hygiene before rebuilding so a stale overlay or leaked worker
  # cannot interfere with the mirror, and keep /debug_ramdisk private.
  run_mount_maintenance
  detach_system_bin_mirror || return 1
  umount -l "$CLONE" 2>/dev/null
  rm -rf "$CLONE" 2>/dev/null
  mkdir -p "$CLONE" 2>/dev/null || return 1
  timeout -k 2 30 "$SUBM" build "$CLONE" "$_g_rm_bin" >>"$LOG" 2>&1 || return 1
  _g_rm_mp=$(magiskd_pid)
  _g_rm_d=""
  [ -n "$_g_rm_mp" ] && _g_rm_d=$(stat -Lc '%d:%i' "/proc/$_g_rm_mp/exe" 2>/dev/null)
  if [ -n "$_g_rm_d" ] && ! mirror_propagation_ok "$_g_rm_d"; then
    log "mirror propagation incomplete after first build; retrying once"
    detach_system_bin_mirror || return 1
    umount -l "$CLONE" 2>/dev/null
    rm -rf "$CLONE" 2>/dev/null
    mkdir -p "$CLONE" 2>/dev/null || return 1
    timeout -k 2 30 "$SUBM" build "$CLONE" "$_g_rm_bin" >>"$LOG" 2>&1 || return 1
  fi
  return 0
}

# Keep every installed third-party app at Deny so a new install cannot hang
# magiskd on the VR prompt that never renders. Existing Allow rows survive.
seed_policies() {
  bin=$(magisk64_bin)
  [ -n "$bin" ] && [ -n "$(magiskd_pid)" ] || return 0
  repair_db_perms
  SQL=/data/local/tmp/rootbeer_guard_policy.sql
  : >"$SQL" 2>/dev/null || return 0
  own=$(pm list packages -U com.horizonx.magisk 2>/dev/null |
    sed -n 's/.*uid:\([0-9]*\).*/\1/p' | head -n 1)
  mgrpkg=$(pm list packages 2>/dev/null | tr -d '\r' | sed -n 's/^package://p' |
    awk '$0 == "com.horizonx.magisk" { print; exit }')
  mgruid=
  if [ -n "$mgrpkg" ]; then
    mgruid=$(pm list packages -U "$mgrpkg" 2>/dev/null |
      sed -n 's/.*uid:\([0-9]*\).*/\1/p' | head -n 1)
  fi
  for u in "$mgruid" "$own"; do
    [ -n "$u" ] &&
      echo "INSERT OR REPLACE INTO policies(uid,policy,until,logging,notification) VALUES($u,2,0,1,0);" >>"$SQL"
  done
  skip=" 0 1000 2000 ${own:-} ${mgruid:-} "
  pm list packages -3 -U 2>/dev/null | while read -r pkg uidf; do
    u=${uidf#uid:}
    case "$u" in ''|*[!0-9]*) continue ;; esac
    case "$skip" in *" $u "*) continue ;; esac
    echo "INSERT OR IGNORE INTO policies(uid,policy,until,logging,notification) VALUES($u,1,0,1,0);" >>"$SQL"
  done
  if [ -s "$SQL" ]; then
    timeout -k 2 15 "$bin" --sqlite "$(cat "$SQL")" >/dev/null 2>&1 || return 1
  fi
  return 0
}

log "guard start pid=$$ duration=${DUR}s interval=${IVL}s"
START=$(date +%s)
END=$((START + DUR))
tick=0
mirror_last_try=0
magisk_fail=0
daemon_fail=0
magisk_next_try=0
magisk_restarts=0
magisk_disabled=0
bridge_state=""
bridge_fail_reason=""
bridge_last_log=0
bridge_next_try=0
bridge_topology_sig=""

# Pre-1.27 sessions wrote an inline /data/local/tmp/rootbeer_daemon_guard.sh.
# An in-place app upgrade leaves that process running; two supervisors would
# restart the daemon independently. Retire it once the new guard owns the lock.
for p in $(ps -A -o pid,args 2>/dev/null | awk '/rootbeer_daemon_guard\.sh/ && !/awk/ {print $1}'); do
  # The old guard is a shell waiting on sleep; mksh can defer SIGTERM until
  # that child exits, so SIGKILL is the reliable upgrade path.
  [ "$p" != "$$" ] && kill -9 "$p" 2>/dev/null
done
rm -f /data/local/tmp/rootbeer_daemon_guard.sh 2>/dev/null

# Clean any mount leak from an earlier session before the first probe. Skipped
# automatically if a post-fs-data stage marker is still fresh.
run_mount_maintenance
bridge_maintenance 1

# Seed the Allow rows first: app_su_ok asks su as the Magisk manager's UID,
# and an armed-without-session guard has no row yet. Otherwise this probe waits
# on the VR prompt that never renders.
seed_policies
if mirror_ok && app_su_ok; then
  ensure_tmp_su
else
  log "tmp su skipped (Magisk mirror not app-UID verified)"
fi

while [ "$(date +%s)" -lt "$END" ]; do
  tick=$((tick + 1))
  echo $$ >"$LOCK" 2>/dev/null

  # The daemon is the last-resort backend and is cheap to probe.
  if ! daemon_ok; then
    daemon_fail=$((daemon_fail + 1))
    # A daemon left by a shell-uid process answers locally but cannot return
    # uid 0; a uid-0 daemon that stopped answering is wedged. Replace the
    # first immediately and the second after three consecutive failures
    # (~135 s), instead of retrying a dead socket until reboot.
    for p in $(pidof rb_daemon 2>/dev/null); do
      u=$(awk '/^Uid:/{print $2}' "/proc/$p/status" 2>/dev/null)
      if [ -n "$u" ] && { [ "$u" != 0 ] || [ "$daemon_fail" -ge 3 ]; }; then
        kill -9 "$p" 2>/dev/null
      fi
    done
    if [ "$daemon_fail" -ge 3 ]; then
      log "daemon unresponsive; replacing it"
      daemon_fail=0
    fi
    if start_daemon; then
      log "daemon restarted"
    else
      log "daemon unavailable; retrying next tick"
    fi
  else
    daemon_fail=0
  fi

  # Do not fight the Magisk payload during its own bootstrap or while a
  # post-fs-data stage is in flight (fresh stage marker written by the payload).
  if [ $(( $(date +%s) - START )) -gt "$BOOTSTRAP_GRACE" ] && ! stage_active; then
    if [ -z "$(magiskd_pid)" ]; then
      now=$(date +%s)
      if [ "$magisk_disabled" != 1 ] && [ "$now" -ge "$magisk_next_try" ]; then
        magisk_fail=0
        magisk_restarts=$((magisk_restarts + 1))
        if [ "$magisk_restarts" -le "$MAX_MAGISK_RESTARTS" ] && start_magiskd; then
          log "magiskd restarted ($magisk_restarts/$MAX_MAGISK_RESTARTS)"
          mirror_last_try=0
          bridge_maintenance 1
        else
          magisk_next_try=$((now + 300))
          if [ "$magisk_restarts" -ge "$MAX_MAGISK_RESTARTS" ]; then
            magisk_disabled=1
            log "magiskd restart budget exhausted; using the uid-0 daemon"
          else
            log "magiskd restart failed; next attempt in 5 min"
          fi
        fi
      fi
    fi

    if [ $((tick % 5)) -eq 1 ] && [ -n "$(magiskd_pid)" ]; then
      if magisk_healthy; then
        magisk_fail=0
      else
        mh_rc=$?
        magisk_fail=$((magisk_fail + 1))
        if [ "$mh_rc" = 2 ]; then
          magisk_fail=2
          log "magisk.db write check failed; policy grants would not persist"
        else
          log "magiskd health probe failed ($magisk_fail/2)"
        fi
        if [ "$magisk_fail" -ge 2 ] && [ "$magisk_disabled" != 1 ]; then
          for p in $(pidof magiskd 2>/dev/null); do kill -9 "$p" 2>/dev/null; done
          if [ "$mh_rc" = 2 ]; then
            log "restarting magiskd to recover a writable policy database"
          else
            log "restarting a wedged magiskd"
          fi
          magisk_fail=0
          magisk_next_try=0
          magisk_restarts=$((magisk_restarts + 1))
          if [ "$magisk_restarts" -le "$MAX_MAGISK_RESTARTS" ] && start_magiskd; then
            bridge_maintenance 1
            if [ "$mh_rc" = 2 ]; then
              seed_policies || log "policy reseed failed after database restart"
            fi
          else
            magisk_next_try=$(( $(date +%s) + 300 ))
            if [ "$mh_rc" = 2 ]; then
              log "magiskd did not restart for database repair"
            else
              log "wedged magiskd did not restart"
            fi
            if [ "$magisk_restarts" -ge "$MAX_MAGISK_RESTARTS" ]; then
              magisk_disabled=1
              log "magiskd restart budget exhausted; using the uid-0 daemon"
            fi
          fi
          mirror_last_try=0
        fi
      fi
    fi

    if [ $((tick % 5)) -eq 1 ] && [ -n "$(magiskd_pid)" ]; then
      run_mount_maintenance
    fi

    if [ $((tick % 5)) -eq 1 ] && [ -n "$(magiskd_pid)" ] && ! mirror_ok; then
      now=$(date +%s)
      # A failed rebuild can leave a half-mounted clone; do not thrash mounts
      # every tick. One attempt per ten minutes is enough to recover.
      if [ $((now - mirror_last_try)) -ge 600 ]; then
        mirror_last_try=$now
        if rebuild_mirror; then
          log "su mirror rebuilt"
          if mirror_ok; then
            log "su mirror healthy and propagated"
            if app_su_ok; then ensure_tmp_su; fi
            bridge_maintenance 1
          else
            log "su mirror rebuilt but health/propagation check failed"
          fi
        else
          log "su mirror rebuild failed"
        fi
      fi
    fi

    # Runs every tick and again during the sleep slices below so a new or
    # restarted zygote/app namespace gets the bridge promptly.
    bridge_maintenance 0

    if [ $((tick % 16)) -eq 1 ] && [ -n "$(magiskd_pid)" ]; then
      if seed_policies; then
        log "policies reseeded"
        # A guard armed without a session, or a link deleted later, gets the
        # path back once its own Allow row exists and the mirror answers.
        if [ ! -e "$TMP_SU" ] && mirror_ok && app_su_ok; then ensure_tmp_su; fi
      else
        log "policy reseed failed"
      fi
    fi
  fi

  # End cleanly if a newer guard took the lock, or the daemon and Magisk are
  # both gone and cannot be restarted for several ticks.
  current=$(cat "$LOCK" 2>/dev/null)
  [ "$current" = "$$" ] || exit 0

  # A fresh zygote (for example after Fix Zygisk reloads the VR framework) must
  # get the socket bridge before apps launch inside it. Poll the bridge in short
  # slices during the normal sleep so a new zygote or app namespace is repaired
  # within seconds rather than waiting up to a full 45s tick.
  _sleep_left=$IVL
  while [ "$_sleep_left" -gt 0 ]; do
    _slice=5
    if [ $(( $(date +%s) - START )) -lt 180 ]; then
      _slice=2
    fi
    [ "$_sleep_left" -ge "$_slice" ] || _slice=$_sleep_left
    sleep "$_slice" 2>/dev/null || sleep 1
    _sleep_left=$((_sleep_left - _slice))
    current=$(cat "$LOCK" 2>/dev/null)
    [ "$current" = "$$" ] || exit 0
    bridge_maintenance 0
    # Wake immediately for the main loop's restart logic if magiskd died,
    # instead of waiting out the rest of the 45s tick. Respect the same grace,
    # stage, and retry gates as that logic so a failed start does not spin.
    _sleep_now=$(date +%s)
    if [ -z "$(magiskd_pid)" ] && [ "$_sleep_now" -ge "$magisk_next_try" ] \
        && [ $((_sleep_now - START)) -gt "$BOOTSTRAP_GRACE" ] && ! stage_active \
        && [ "$magisk_disabled" != 1 ]; then
      _sleep_left=0
    fi
  done
done

rm -f "$LOCK" 2>/dev/null
log "guard exit"
