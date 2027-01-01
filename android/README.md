# EureKa.root for Android

Standalone Android app (APK) that turns a Meta Quest 3 / Quest 3S into the host for the Cranberry runtime root.

## What it does

- Downloads the Cranberry payload from this repository's GitHub raw files.
- Talks to the headset's own **Wireless debugging ADB** on `127.0.0.1` using a bundled arm64 `adb` binary + platform and pairing flow.
- Pushes the payload to `/data/local/tmp` and runs the KASLR leak → `wq7x_run` exploit → runtime Magisk session entirely on-device.
- Same dark **EureKa.root** dashboard/console UI, adapted for touch.
- Persistent amber caution banner at the top of every page: **Cranberry is de-functional with vector.**
- **v1.1:** live Unroot, terminal command runner on the Console tab, LED colour presets, reboot button, animated UI and automatic display wake when the root chain finishes.
- **v1.2:** live GitHub update checker. On launch (and from About → Check for updates) the app queries the latest release. If a newer version is published it shows a prompt and downloads the APK straight from GitHub into Downloads via Android DownloadManager. If there is no newer release it simply reports up to date.
- **v1.3:** Domain Blocker (bind-mounted hosts file with Singularity's telemetry/social/auth/store/media/misc categories + custom domains) and OTA Update Blocker (updater URL redirects, defer/app-update/shutdown preferences, NuxOtaIntentService toggle).
- **v1.4:** OTA hardening. Disables `com.oculus.updater` and `com.oculus.nux.ota`, redirects updater URLs, sets `ota_disable_automatic_update`, turns defer/app-update/shutdown preferences off, restricts both packages in the background, cancels in-progress/pending `update_engine` work and runs a live guard that cancels new attempts. Adds an Update / OTA domain category (selected by default).
- **v1.5:** One-tap update install. When a newer release is found, the app asks "Do you want to update EureKA.root?"; **Install update** downloads the APK and automatically opens the Android package-installer prompt for the update (no manual trip to Downloads). If Android has not granted install permission, the app opens the unknown-apps permission screen and resumes the installer on return. Tapping **Connect** while disconnected now opens stock Android Settings at the **Wireless debugging** entry automatically (Developer options → Wireless debugging; Developer Mode required).
- **v1.5.1:** Automatic Wireless debugging port discovery (Android NSD discovers `_adb-tls-pairing._tcp` and `_adb-tls-connect._tcp`, verified on loopback; ports auto-fill and pair/connect can wait for them). OTA blocker now accepts a platform-protected `com.oculus.updater` instead of failing the whole block: it applies Singularity's `package-restrictions.xml` (+ `.reservecopy`) disable for the next boot, records it as protected, and keeps redirects, prefs, standby/appops, engine cancel and the live guard active in the current session. Oculus preference readback now parses the value field instead of the trailing `(user 0)` text. Zygisk status + **Fix Zygisk**: enables Magisk Zygisk, restarts magiskd on the same tmpfs/inode to inject the loader without breaking the `/system/bin` mirror, re-arms the bridge, and restarts zygote once; root sessions with Zygisk armed now trigger that reload automatically.
- **v1.6:** Frida Server card in Tweaks. **Install latest + start** looks up the latest `frida/frida` release, downloads the `android-arm64` frida-server `.xz` to the app cache with SHA-256 verification, pushes it to `/data/local/tmp`, decompresses it via Magisk busybox (fallback: system `unxz` or `magiskboot decompress`), writes `/data/local/tmp/frida-server`, and starts it on `127.0.0.1:27042` under root. Includes **Stop**, **Refresh status**, cached-asset reuse, and digest-checked downloads. PC attach: `adb forward tcp:27042 tcp:27042` then `frida -H 127.0.0.1:27042`.
- **v1.60.4:** Fixed superuser grants that silently did not apply. `magisk --sqlite` exits 0 even when SQLite rejects a write, so the old policy-DB health checks could pass while magiskd held a read-only handle. Eureka now verifies writes by reading a sentinel back and restarts magiskd if it fails. The Fix Zygisk path also verifies and repairs the DB handle after its post-fs-data stage, and the root guard now detects a non-persisting DB write immediately and reseeds policies after the restart. Both updated scripts are bundled in the APK and overlaid onto the cached/downloaded payload, so updating the app is enough to pick up the repair.
- **v1.60.5:** Added **Tweaks → Root Apps** for granting or revoking Magisk superuser without the VR prompt or Magisk's Superuser screen. It lists installed user apps with their current su policy, writes Allow/Deny directly to Magisk's `policies` table through a root script, and reads the row back to confirm it persisted. Fix Zygisk now always pushes the staged guard, Magisk APK and shim instead of skipping them when an older copy exists in `/data/local/tmp`.
- **v1.60.6:** Fixed app `su` failing with `Cannot connect to daemon: No such file or directory` even though `/system/bin/su` exists and `/data/local/tmp/su` is present. The root guard now mounts the private `/debug_ramdisk` bridge into already-running user-app namespaces as well as zygotes, so apps launched before rooting or during a zygote reload can see the Magisk daemon socket. Bridge maintenance polls every 5s (every 2s for the first 3 minutes), and immediately wakes the guard's restart logic if magiskd disappears. **Tweaks → Root Apps** now also stops the target app after saving its policy so it relaunches with the new state, and excludes the internal Magisk manager from the list.

## Requirements

- Meta Quest 3 (eureka, build `53145330044500520`) or Quest 3S (panther, build `4183210031400610`)
- Kernel `5.10.252-ge3ce31dc3774` (verified by the payload)
- Wireless debugging enabled in the headset's Developer settings
- Internet access on the headset for the one-time payload download

## Install & use

1. Sideload [`EureKa.root.apk`](EureKa.root.apk):
   ```
   adb install -r android\EureKa.root.apk
   ```
   (or copy the APK to the headset and open it with the package installer)
2. Open **EureKa.root** on the headset.
3. The app automatically downloads the payload from GitHub.
4. Tap **Connect** top-right:
   - Android Settings opens at **Wireless debugging** automatically (you can also reopen it with **Open Wireless debugging**).
   - In the headset: **Settings → Developer → Wireless debugging → Pair device with pairing code**.
   - Keep the pairing dialog open and return to EureKA.root; the **pairing port** and **connect port** are filled automatically. Enter only the **6-digit code** and tap **Pair + connect**. Manual entry still overrides detection.
   - On later runs leave the connect port blank and tap **Connect only**; the current connect port is detected automatically.
5. Tap **ROOT HEADSET**. The Console tab shows the probe/exploit output. The headset display is put to sleep during the race.
6. After the root chain finishes the display wakes automatically and the app refreshes to show the root state. If it stays dark, press the power button once the run has finished.

## Tweaks tab

- **LED**: purple / cyan / blue / green / red / white / off.
- **Unroot headset**: live runtime unroot using the bundled cleanup + probe scripts (asks for confirmation first).
- **Reboot headset**: reboots so the one-attempt-per-boot record resets.
- **Check root state**: reads `su -c id -u`, `au -c id -u` and SELinux over local ADB.
- **Domain Blocker**: requires root; select categories and/or add custom domains, then Apply. Applying with **Auth / Account** or **Store / Entitlements** checked shows a warning first, since those can sign you out or break the Store/downloads. Turn off unmounts the hosts file and removes `/data/adb/eureka/hosts`. Does not touch foreign hosts mounts.
- **OTA Update Blocker**: requires root; blocks or restores Meta system/app updates. Block uses package disable for `com.oculus.updater` + `com.oculus.nux.ota`, URL and auto-OTA overrides, update preferences, standby/appops restrictions, `update_engine_client --cancel/--reset_status`, and a live `update_engine_client --follow` guard. If the build refuses to disable `com.oculus.updater` (`Cannot disable a protected package`, seen on Quest 3S), the blocker records it as platform-protected, applies Singularity's `package-restrictions.xml` disable to the package and its reserve copy, and stays active on the remaining layers. The XML package disable is queued for the next boot; current-session blocking still comes from URLs, prefs, appops, engine cancel and the live guard. The live guard is a root process; package/settings layers persist across reboot, the guard does not. Restore stops the guard, re-enables packages/components that were disabled, reverts the package-restrictions patch and restores stock preferences; a reboot may be needed for package state changes to apply.
- **Zygisk**: shows Magisk Zygisk state. **Fix Zygisk** enables the Magisk DB setting, restarts only `magiskd` on the existing `/debug_ramdisk` tmpfs (preserving the `/system/bin` mirror inode), runs Magisk's post-fs-data/service/boot-complete stages to inject `libzygisk.so` and start module services, restarts the root guard, then queues a detached zygote reload (8-second delay, so the guard and module services settle before the new zygote starts) to load Zygisk. The screen may show the boot animation and a short black screen while the VR framework returns (about a minute); root stays active. If Zygisk is already active, the button becomes **Reload Zygisk modules**: it reruns the full Magisk service stage and restarts the framework, which is required after installing or updating a Zygisk module (such as Vector) so the module's `service.sh` can start its daemon without a reboot. Root sessions with Zygisk already enabled reload the framework automatically after the chain completes.
- **Frida Server**: requires root and internet. **Install latest + start** queries the latest `frida/frida` release and installs/launches the `android-arm64` server. Downloads are SHA-256 checked against the GitHub release digest, can be reused from cache, and are decompressed on-device using Magisk's busybox (with `unxz`/`magiskboot` fallbacks). The server listens on `127.0.0.1:27042` only; use `adb forward tcp:27042 tcp:27042` from your PC and connect with `frida -H 127.0.0.1:27042`. **Stop** terminates the `/data/local/tmp/frida-server` process; **Refresh status** reports installed version, PID and port state.

## How it works

- The app bundles a standalone arm64 `adb` (AOSP adb 37.0.1, built by ShingWong08) as `libadb.so`. It runs `adb start-server`, `adb pair`, `adb connect`, `adb push`, and `adb shell` with its own ADB home under the app's files directory. The bundled build omits mDNS, so port discovery uses Android's `NsdManager` instead; each resolved port is verified by a loopback TCP connect before it is used.
- **Fix Zygisk** runs the bundled copy of `payload/singularity_magisk.sh` (`zygisk_magisk.sh`, staged at build time) with `SL_ZYGISK_FIX=1`. The fix mode writes `zygisk=1` to Magisk, restarts the daemon on the live tmpfs, runs the Magisk boot stages, re-arms the guard and reports the loader/bridge state. The app then restarts zygote; the root guard is built to repair the `/system/bin` and `/debug_ramdisk` bridges across a zygote restart.
- The APK also bundles `payload/guard.sh` as `root_guard.sh` and overlays both it and the bundled `singularity_magisk.sh` onto the app's payload cache at download/root/Fix Zygisk time. A cache from an older release therefore cannot keep the previous policy-DB guard running after the app is updated.
- **Tweaks → Root Apps** runs `assets/root_apps.sh` on-device as root. The script lists `policies` through Magisk's `--sqlite`, writes an Allow/Deny row with `INSERT OR REPLACE`, then reads that UID's row back and reports success only if it persisted. This gives users a working grant path when Magisk's VR prompt or Superuser screen fails.
- `assets/eureka_root.sh` is the on-device orchestrator: it validates device/build/kernel, checks the one-per-boot record, runs `wq7x_kprobe`, parses the kernel log tail for the `process_preds+0x6c8` WARN and `x28`, computes the KASLR slide, launches `wq7x_run` with the profile's tuned args (and slide for Quest 3S), and verifies `su`/`au`.
- The exploit binaries/scripts themselves are downloaded from the repo root `out/`, `quest3s/out/` and `payload/` — nothing is hardcoded in the APK.

## Build

Requires Android SDK (platform 34, build-tools 36) and Android Studio's JBR.

```
powershell -ExecutionPolicy Bypass -File android\build.ps1
```

The build script uses `aapt2`, `javac`, `d8`, `zipalign` and `apksigner` directly. Keystore is generated as `android\debug.keystore` on first build.

## Credit

Cranberry payload and original host flow: **HorizonX-PC** by **Jamman101213** — https://github.com/Jamman101213/HorizonX-PC
Domain-block list and update-blocker reference: **Singularity** by **Lumince** — https://github.com/Lumince/singularity
Live update-engine cancel/watch pattern: **EventHorizon** by **veygax** — https://github.com/veygax/eventhorizon
Bundled arm64 `adb`: **ShingWong08/adb-for-arm64** (AOSP adb 37.0.1) — licences under `third_party/adb/`.
EureKa.root Android wrapper: original UI, downloader and orchestrator code.

The upstream HorizonX-PC repository had no declared licence when this was extracted. Get permission before redistributing the payload publicly.
