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

ota_disable_pkg() {
  n="$1"; p="$2"
  if ! pkg_installed "$p"; then
    echo "__HX_OTA_STEP__=$n: not installed"
    return 0
  fi
  o="$(pm disable-user --user 0 "$p" 2>&1)"; r=$?
  o2=""; r2=1
  if [ $r -ne 0 ]; then
    o2="$(pm disable --user 0 "$p" 2>&1)"; r2=$?
  fi
  combined="$(printf '%s\n%s' "$o" "$o2" | tr '\n' ' ')"

  # Some Oculus system packages, notably com.oculus.updater on Quest 3S, are
  # flagged protected by PackageManagerService. Root cannot set them disabled.
  # Treat that as a platform constraint rather than a failed block: the URL
  # redirects, update preferences, standby/appops limits, engine cancel and
  # live guard still apply. Record the package so the app can report it.
  if [ $r -ne 0 ] && [ $r2 -ne 0 ]; then
    if printf '%s' "$combined" | grep -qi 'protected package'; then
      ota_mark_protected "$n" "$p"
      return 0
    fi
    ota_fail=1
    echo "__HX_OTA_FAIL__=$n: $combined"
    ota_opt "fallback_stop:$n" am force-stop "$p"
    return 0
  fi

  if pm list packages -d --user 0 2>/dev/null | grep -qx "package:$p"; then
    echo "__HX_OTA_STEP__=$n: disabled"
  elif printf '%s' "$combined" | grep -qi 'protected package'; then
    ota_mark_protected "$n" "$p"
  else
    ota_fail=1
    echo "__HX_OTA_FAIL__=$n: still enabled"
    ota_opt "fallback_stop:$n" am force-stop "$p"
  fi
}

ota_mark_protected() {
  n="$1"; p="$2"
  printf '%s\n' "$p" >> "$PROTECTED" 2>/dev/null
  chmod 644 "$PROTECTED" 2>/dev/null
  ota_warn=1
  echo "__HX_OTA_WARN__=$n: platform-protected; relying on redirects, update prefs, standby/appops and live guard"
  echo "__HX_OTA_STEP__=$n: protected"
  echo "__HX_OTA_PROTECTED__=$p"
  if [ "$p" = "com.oculus.updater" ]; then
    ota_patch_updater_restrictions
  fi
  ota_opt "fallback_stop:$n" am force-stop "$p"
}

# Singularity's approach for a protected com.oculus.updater: PackageManager
# refuses runtime disable, so mark it disabled-user in package-restrictions.xml
# (and its reserve copy). The boot-time package scan honours that state; the
# package cannot be changed while running, so the effect is queued for the next
# boot. Runtime layers (URLs, prefs, appops, engine cancel, live guard) already
# block updates in the current session.
ota_patch_updater_restrictions() {
  patched=0
  for f in "$PKG_RESTRICT" "$PKG_RESTRICT_COPY"; do
    [ -f "$f" ] || continue
    if ! grep -q 'name="com\.oculus\.updater"' "$f" 2>/dev/null; then
      ota_warn=1
      echo "__HX_OTA_WARN__=updater_pkg_restrict: updater entry missing in $(basename "$f")"
      continue
    fi
    if sed -i '/name="com\.oculus\.updater"/{s/enabled="1"/enabled="2"/;s/enabled="3"/enabled="2"/;/enabled="[23]"/!s/first-install-time/enabled="2" first-install-time/}' "$f" 2>/dev/null \
        && grep -q 'name="com\.oculus\.updater".*enabled="2"' "$f" 2>/dev/null; then
      patched=1
      echo "__HX_OTA_STEP__=updater_pkg_restrict: patched $(basename "$f")"
    else
      ota_warn=1
      echo "__HX_OTA_WARN__=updater_pkg_restrict: could not patch $(basename "$f")"
    fi
  done
  if [ "$patched" = 1 ]; then
    printf '%s\n' com.oculus.updater > "$PKG_RESTRICT_MARK" 2>/dev/null
    chmod 644 "$PKG_RESTRICT_MARK" 2>/dev/null
    echo "__HX_OTA_STEP__=updater_pkg_restrict: disabled on next boot"
  else
    ota_warn=1
    echo "__HX_OTA_WARN__=updater_pkg_restrict: package-restrictions not patched"
  fi
}

stop_guard
rm -f "$PROTECTED"

ota_try ota_update_server_url settings put global ota_update_server_url http://127.0.0.1/
ota_try ota_download_url settings put global ota_download_url http://127.0.0.1/
ota_try ota_disable_automatic_update settings put global ota_disable_automatic_update 1

PREF=/system_ext/bin/oculuspreferences
[ -x "$PREF" ] || PREF=$(command -v oculuspreferences 2>/dev/null)
if [ -n "$PREF" ] && [ -x "$PREF" ]; then
  ota_try auto_up_defer_time_ms "$PREF" --setc auto_up_defer_time_ms 999999999999
  ota_try app_auto_updates_enabled "$PREF" --setc app_auto_updates_enabled 0
  ota_try update_before_shutdown_enabled "$PREF" --setc update_before_shutdown_enabled 0
else
  ota_fail=1
  echo "__HX_OTA_FAIL__=oculuspreferences: not found"
fi

for p in com.oculus.updater com.oculus.nux.ota; do
  if pkg_installed "$p"; then
    ota_opt "standby:$p" am set-standby-bucket "$p" restricted
    ota_opt "appops:$p" cmd appops set "$p" RUN_ANY_IN_BACKGROUND deny
  fi
done

if pkg_installed com.oculus.nux.ota; then
  ota_opt disable_nuxota_component pm disable --user 0 com.oculus.nux.ota/.NuxOtaIntentService
fi

UEC=/system/bin/update_engine_client
[ -x "$UEC" ] || UEC=$(command -v update_engine_client 2>/dev/null)
if [ -n "$UEC" ] && [ -x "$UEC" ]; then
  ota_opt cancel_current_update "$UEC" --cancel
  sleep 1
  ota_opt reset_pending_update "$UEC" --reset_status
else
  ota_warn=1
  echo "__HX_OTA_WARN__=update_engine_client: not found"
fi

ota_disable_pkg updater_package com.oculus.updater
ota_disable_pkg nuxota_package com.oculus.nux.ota

if [ -f "$STAGE" ]; then
  rm -f "$GUARD"
  cp "$STAGE" "$GUARD"
  rm -f "$STAGE"
  chmod 700 "$GUARD"
  if command -v setsid >/dev/null 2>&1; then
    setsid sh "$GUARD" </dev/null >/dev/null 2>&1 &
  else
    nohup sh "$GUARD" </dev/null >/dev/null 2>&1 &
  fi
  sleep 1
  guard_ok=0
  if [ -f "$PIDFILE" ]; then
    gp=$(cat "$PIDFILE" 2>/dev/null)
    case "$gp" in
      ''|*[!0-9]*) ;;
      *) if [ -d "/proc/$gp" ]; then guard_ok=1; fi ;;
    esac
  fi
  if [ "$guard_ok" = "1" ]; then
    echo "__HX_OTA_STEP__=live_guard: running pid $gp"
  else
    ota_warn=1
    echo "__HX_OTA_WARN__=live_guard: not running"
  fi
else
  ota_warn=1
  echo "__HX_OTA_WARN__=live_guard: script missing"
fi

echo "__HX_OTA_FAIL=$ota_fail"
echo "__HX_OTA_WARN=$ota_warn"
if [ "$ota_fail" -eq 0 ]; then
  echo "__HX_OTA_OK__=1"
else
  echo "__HX_OTA_OK__=0"
fi
