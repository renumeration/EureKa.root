#!/system/bin/sh

ota_fail=0
ota_warn=0
GUARD=/data/local/tmp/eureka_ota_guard.sh
STAGE=/data/local/tmp/eureka_ota_guard.stage
PIDFILE=/data/local/tmp/eureka_ota_guard.pid
PROTECTED=/data/local/tmp/eureka_ota_protected
PKG_RESTRICT=/data/system/users/0/package-restrictions.xml
PKG_RESTRICT_COPY=${PKG_RESTRICT}.reservecopy
PKG_RESTRICT_MARK=/data/local/tmp/eureka_ota_pkg_restrict

ota_try() {
  n="$1"; shift
  o="$("$@" 2>&1)"; r=$?
  if [ $r -ne 0 ]; then
    ota_fail=1
    echo "__HX_OTA_FAIL__=$n: $(printf '%s' "$o" | tr '\n' ' ')"
  else
    echo "__HX_OTA_STEP__=$n: ok"
  fi
}

ota_opt() {
  n="$1"; shift
  o="$("$@" 2>&1)"; r=$?
  if [ $r -ne 0 ]; then
    ota_warn=1
    echo "__HX_OTA_WARN__=$n: $(printf '%s' "$o" | tr '\n' ' ')"
  else
    echo "__HX_OTA_STEP__=$n: ok"
  fi
}

pkg_installed() {
  pm list packages 2>/dev/null | grep -qx "package:$1"
}

stop_guard() {
  if command -v pkill >/dev/null 2>&1; then
    pkill -f '/data/local/tmp/eureka_ota_guard.sh' 2>/dev/null
    pkill -f 'update_engine_client --follow' 2>/dev/null
  fi
  if [ -f "$PIDFILE" ]; then
    gp=$(cat "$PIDFILE" 2>/dev/null)
    case "$gp" in
      ''|*[!0-9]*) ;;
      *)
        if [ -r "/proc/$gp/cmdline" ]; then
          if tr '\0' ' ' < "/proc/$gp/cmdline" 2>/dev/null | grep -q 'eureka_ota_guard.sh'; then
            kill "$gp" 2>/dev/null
          fi
        else
          kill "$gp" 2>/dev/null
        fi
        ;;
    esac
  fi
  rm -f "$PIDFILE"
}

stop_guard

ota_unpatch_updater_restrictions() {
  if [ ! -f "$PKG_RESTRICT_MARK" ]; then
    echo "__HX_OTA_STEP__=updater_pkg_restrict_restore: not patched"
    return 0
  fi
  reverted=0
  found=0
  failed=0
  for f in "$PKG_RESTRICT" "$PKG_RESTRICT_COPY"; do
    [ -f "$f" ] || continue
    if grep -q 'name="com\.oculus\.updater".*enabled="2"' "$f" 2>/dev/null; then
      found=1
      if sed -i '/name="com\.oculus\.updater"/{s/enabled="2"/enabled="1"/}' "$f" 2>/dev/null \
          && grep -q 'name="com\.oculus\.updater".*enabled="1"' "$f" 2>/dev/null; then
        reverted=1
        echo "__HX_OTA_STEP__=updater_pkg_restrict_restore: patched $(basename "$f")"
      else
        failed=1
        echo "__HX_OTA_WARN__=updater_pkg_restrict_restore: could not patch $(basename "$f")"
      fi
    fi
  done
  if [ "$failed" = 1 ]; then
    ota_fail=1
    echo "__HX_OTA_FAIL__=updater_pkg_restrict_restore: could not revert package-restrictions"
    return 0
  fi
  if [ "$reverted" = 1 ]; then
    echo "__HX_OTA_STEP__=updater_pkg_restrict_restore: enabled on next boot"
  elif [ "$found" = 0 ]; then
    echo "__HX_OTA_STEP__=updater_pkg_restrict_restore: already enabled or replaced by system"
  fi
  rm -f "$PKG_RESTRICT_MARK"
}

ota_try ota_update_server_url settings delete global ota_update_server_url
ota_try ota_download_url settings delete global ota_download_url
ota_try ota_disable_automatic_update settings delete global ota_disable_automatic_update

PREF=/system_ext/bin/oculuspreferences
[ -x "$PREF" ] || PREF=$(command -v oculuspreferences 2>/dev/null)
if [ -n "$PREF" ] && [ -x "$PREF" ]; then
  ota_try auto_up_defer_time_ms "$PREF" --setc auto_up_defer_time_ms 2592000000
  ota_try app_auto_updates_enabled "$PREF" --setc app_auto_updates_enabled 1
  ota_try update_before_shutdown_enabled "$PREF" --setc update_before_shutdown_enabled 1
else
  ota_fail=1
  echo "__HX_OTA_FAIL__=oculuspreferences: not found"
fi

HAS_PKG_RESTRICT=0
[ -f "$PKG_RESTRICT_MARK" ] && HAS_PKG_RESTRICT=1

if pkg_installed com.oculus.updater; then
  if pm list packages -d --user 0 2>/dev/null | grep -qx 'package:com.oculus.updater'; then
    if [ "$HAS_PKG_RESTRICT" = 1 ]; then
      # The XML revert below re-enables it on the next boot; a live pm enable
      # can still fail on a protected package, so keep that non-fatal.
      ota_opt enable_updater_package pm enable --user 0 com.oculus.updater
    else
      ota_try enable_updater_package pm enable --user 0 com.oculus.updater
    fi
  else
    echo "__HX_OTA_STEP__=enable_updater_package: not disabled"
  fi
  ota_opt standby_updater am set-standby-bucket com.oculus.updater active
  ota_opt appops_updater cmd appops set com.oculus.updater RUN_ANY_IN_BACKGROUND default
fi

if pkg_installed com.oculus.nux.ota; then
  if pm list packages -d --user 0 2>/dev/null | grep -qx 'package:com.oculus.nux.ota'; then
    ota_try enable_nuxota_package pm enable --user 0 com.oculus.nux.ota
  else
    echo "__HX_OTA_STEP__=enable_nuxota_package: not disabled"
  fi
  ota_try enable_nuxota_component pm enable --user 0 com.oculus.nux.ota/.NuxOtaIntentService
  ota_opt standby_nuxota am set-standby-bucket com.oculus.nux.ota active
  ota_opt appops_nuxota cmd appops set com.oculus.nux.ota RUN_ANY_IN_BACKGROUND default
fi

ota_unpatch_updater_restrictions

rm -f "$GUARD" "$STAGE" "$PROTECTED" /data/local/tmp/eureka_ota_guard.log

echo "__HX_OTA_FAIL=$ota_fail"
echo "__HX_OTA_WARN=$ota_warn"
if [ "$ota_fail" -eq 0 ]; then
  echo "__HX_OTA_OK__=1"
else
  echo "__HX_OTA_OK__=0"
fi
