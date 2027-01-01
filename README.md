# EureKa.root

Android APK for rooting Meta Quest 3 / Quest 3S with the **Cranberry** runtime-root payload.

- Downloads the Cranberry payload from this repository on launch.
- Connects to the headset's own Wireless debugging ADB on `127.0.0.1`, **auto-detecting the pairing and connect ports** via Android NSD (only the 6-digit code needs entering; manual ports remain available).
- One-tap **ROOT HEADSET** — runs the KASLR probe, `wq7x_run`, runtime Magisk session and verification.
- Persistent amber caution banner across the top of the app: **Cranberry is de-functional with vector.**
- **Superuser grants that actually stick** — Eureka writes a probe to Magisk's policy database and reads it back before trusting it. If magiskd is holding a read-only DB handle (Allow/Deny toggles fail silently), the root guard restarts it with a writable `magisk.db`.
- **Tweaks → Root Apps** — allow or deny Magisk superuser for any installed app directly from EureKa.root, bypassing Magisk's VR prompt and Superuser screen. Eureka writes the policy, reads it back to verify persistence, restarts the target app, and reports any failure.
- **Magisk socket bridge for running apps** — the root guard now mounts the `/debug_ramdisk` bridge into already-running app namespaces as well as zygotes, and rechecks in seconds during the first few minutes. Apps opened before root or during a VR-framework reload can reach the Magisk daemon instead of failing with `Cannot connect to daemon`.
- **Console** tab with live root output and a shell command box.
- **Tweaks** tab: LED colours, live **Unroot**, **Reboot**, root check, **Domain Blocker** (Singularity hosts categories + custom domains, bind-mounted over `/system/etc/hosts`; warns before applying Auth / Account or Store / Entitlements), **OTA Update Blocker** (disables the updater and NUX OTA packages, redirects OTA URLs, turns update preferences off, restricts background access, cancels `update_engine` activity and arms a live guard; when a build marks `com.oculus.updater` platform-protected, it also applies Singularity's package-restrictions disable for the next boot, while the current layers count as active) and **Zygisk** status with a **Fix Zygisk** button (enables Magisk Zygisk, reinitializes the runtime Magisk daemon without replacing its tmpfs, then restarts the VR framework once to load it; when Zygisk is already active the button becomes **Reload Zygisk modules** and reruns Magisk's service stage so newly installed Zygisk modules such as Vector can start their daemons).
- **Frida Server** card in Tweaks: downloads the latest Android arm64 `frida-server` release from `frida/frida` (SHA-256 checked against GitHub's digest), installs it to `/data/local/tmp/frida-server`, and starts it on `127.0.0.1:27042`, with Stop and Refresh status controls. From a PC: `adb forward tcp:27042 tcp:27042`, then `frida -H 127.0.0.1:27042`.
- Live **GitHub update checker** with one-tap download and automatic Android update prompt.
- Auto-wakes the headset display when the root chain finishes.

## Download

Latest APK: https://github.com/renumeration/EureKa.root/releases/latest

All releases: https://github.com/renumeration/EureKa.root/releases

Install:

```cmd
adb install -r android\EureKa.root.apk
```

or copy the APK to the headset and open it with the package installer.

## Usage

1. Enable **Wireless debugging** in the headset's Developer settings.
2. Open **EureKa.root** on the headset. Payload downloads automatically from GitHub.
3. Tap **Connect** — Android Settings opens at **Wireless debugging**. Turn it on, open **Pair device with pairing code**, keep that dialog open and return to EureKa.root. The pairing and connect ports are auto-detected; enter the 6-digit code → **Pair + connect**. On later runs, leave the connect port blank and tap **Connect only** (manual ports still override detection).
4. Tap **ROOT HEADSET**. The display sleeps during the race and wakes when the chain finishes.
5. After root, try the **Tweaks** tab. **Fix Zygisk** queues a detached zygote reload after 8 seconds; the screen may show the boot animation and go black while the VR framework returns (about a minute), then root stays active. If you installed a Zygisk module after enabling Zygisk, tap **Reload Zygisk modules** the same way. **Frida Server → Install latest + start** downloads and launches the latest arm64 frida-server.
6. To allow superuser for an app, open **Tweaks → Root Apps**, find it, tap **Allow** and confirm. This writes and verifies Magisk's policy directly, so it works even if Magisk's VR prompt or Superuser screen will not apply the grant.

Supported builds: Quest 3 `eureka` `53145330044500520` · Quest 3S `panther` `4183210031400610` · kernel `5.10.252-ge3ce31dc3774`.

## Community

Join the Discord: https://discord.gg/kVqgjqQDe2

## Repository layout

- `android/` — app source, APK, build script, assets and adb licenses (`android/README.md`)
- `out/wq7x_run`, `quest3s/out/wq7x_run` — Cranberry exploit binaries (downloaded by the app)
- `payload/` — runtime payload scripts/binaries and Magisk APK (downloaded by the app)
- `.github/workflows/release.yml` — builds GitHub releases from tags

## Build

Requires Android SDK platform 34, build-tools 36 and Android Studio's JBR.

```powershell
powershell -ExecutionPolicy Bypass -File android\build.ps1
```

## Credits

- **HorizonX-PC** by Jamman101213 — https://github.com/Jamman101213/HorizonX-PC (Cranberry payload and exploit)
- **Magisk** by topjohnwu and contributors — https://github.com/topjohnwu/Magisk
- **Singularity** by Lumince — https://github.com/Lumince/singularity (Domain Blocker hosts categories and update-blocker behaviour)
- **EventHorizon** by veygax — https://github.com/veygax/eventhorizon (live `update_engine` cancel/watch pattern)
- **adb-for-arm64** by ShingWong08 (bundled arm64 adb for the app)

EureKa.root is only the Android UI/app wrapper. See [CREDITS.md](CREDITS.md).
