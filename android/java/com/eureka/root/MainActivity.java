package com.eureka.root;

import android.app.Activity;
import android.app.DownloadManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.ResolveInfo;
import android.database.Cursor;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.provider.Settings;
import android.view.View;
import android.view.WindowManager;
import android.webkit.JavascriptInterface;
import android.webkit.WebChromeClient;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import org.json.JSONObject;
import org.json.JSONArray;

import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

public class MainActivity extends Activity {
    private static final String BASE = "https://raw.githubusercontent.com/renumeration/EureKa.root/main/";
    private static final String EXPECTED_KERNEL = "5.10.252-ge3ce31dc3774";
    private static final Pattern INTEGER = Pattern.compile("-?\\d+");
    private static final String[] REMOTE_FILES = {
            "wq7x_run", "wq7x_kprobe", "cranberry_payload.sh", "session.sh",
            "singularity_magisk.sh", "guard.sh", "librootbeer_su.so",
            "HorizonX-Magisk.apk", "asuid", "submount", "fixdir", "rb_daemon", "rb_su"
    };

    private WebView web;
    private final Handler ui = new Handler(Looper.getMainLooper());
    private final ExecutorService exec = Executors.newSingleThreadExecutor();
    private volatile Process rootProc;
    private volatile boolean rootRunning = false;
    private volatile boolean payloadBusy = false;
    private File payloadDir;
    private File rootScriptLocal;
    private File unrootCleanupLocal;
    private File unrootProbeLocal;
    private File otaGuardLocal;
    private volatile boolean awaitingInstallPermission = false;
    private volatile String pendingInstallUri = "";
    private volatile String pendingInstallVersion = "";
    private volatile String pendingInstallUrl = "";
    private volatile boolean installerPromptOpen = false;

    private static final class Profile {
        String key = "";
        String label = "";
        String codename = "";
        String expectedBuild = "";
        boolean supported = false;
        boolean buildOk = false;
        boolean kernelOk = false;
        String device = "";
        String build = "";
        String kernel = "";
        String model = "";
        String release = "";
    }

    private Profile profile() {
        Profile p = new Profile();
        p.device = Build.DEVICE == null ? "" : Build.DEVICE.toLowerCase(Locale.ROOT);
        p.model = Build.MODEL == null ? "" : Build.MODEL;
        p.build = Build.VERSION.INCREMENTAL == null ? "" : Build.VERSION.INCREMENTAL;
        p.release = Build.VERSION.RELEASE == null ? "" : Build.VERSION.RELEASE;
        p.kernel = System.getProperty("os.version", "");
        if (p.kernel.isEmpty()) {
            try {
                Process pr = Runtime.getRuntime().exec(new String[]{"/system/bin/uname", "-r"});
                BufferedReader br = new BufferedReader(new InputStreamReader(pr.getInputStream()));
                p.kernel = br.readLine();
                br.close();
            } catch (Exception ignored) {
            }
        }
        if (p.device.equals("eureka")) {
            p.key = "quest3";
            p.label = "Quest 3";
            p.codename = "eureka";
            p.expectedBuild = "53145330044500520";
        } else if (p.device.equals("panther")) {
            p.key = "quest3s";
            p.label = "Quest 3S";
            p.codename = "panther";
            p.expectedBuild = "4183210031400610";
        }
        p.kernelOk = EXPECTED_KERNEL.equals(p.kernel);
        p.buildOk = !p.expectedBuild.isEmpty() && p.expectedBuild.equals(p.build);
        p.supported = !p.key.isEmpty() && p.kernelOk && p.buildOk;
        return p;
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        getWindow().setFlags(WindowManager.LayoutParams.FLAG_FULLSCREEN, WindowManager.LayoutParams.FLAG_FULLSCREEN);
        getWindow().addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON);
        payloadDir = new File(getFilesDir(), "payload");
        if (!payloadDir.exists()) payloadDir.mkdirs();
        rootScriptLocal = new File(getFilesDir(), "eureka_root.sh");
        copyAsset("eureka_root.sh", rootScriptLocal);
        unrootCleanupLocal = new File(getFilesDir(), "unroot_cleanup.sh");
        copyAsset("unroot_cleanup.sh", unrootCleanupLocal);
        unrootProbeLocal = new File(getFilesDir(), "unroot_probe.sh");
        copyAsset("unroot_probe.sh", unrootProbeLocal);
        otaGuardLocal = new File(getFilesDir(), "eureka_ota_guard.sh");
        copyAsset("ota_guard.sh", otaGuardLocal);

        web = new WebView(this);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        s.setAllowFileAccess(true);
        s.setAllowContentAccess(true);
        s.setTextZoom(100);
        web.setBackgroundColor(0xFF0F1014);
        web.setWebViewClient(new WebViewClient());
        web.setWebChromeClient(new WebChromeClient());
        web.addJavascriptInterface(new Bridge(), "Android");
        setContentView(web);
        web.loadUrl("file:///android_asset/index.html");
    }

    @Override
    public void onBackPressed() {
        if (web != null && web.canGoBack()) web.goBack();
        else super.onBackPressed();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (awaitingInstallPermission && !pendingInstallUri.isEmpty()) {
            if (getPackageManager().canRequestPackageInstalls()) {
                awaitingInstallPermission = false;
                String uri = pendingInstallUri;
                String version = pendingInstallVersion;
                String url = pendingInstallUrl;
                ui.postDelayed(() -> launchUpdateInstaller(Uri.parse(uri), version, url), 350);
            } else {
                emitUpdate("permission", "Install permission is still off. Enable 'Install unknown apps' for EureKA.root, then come back.", currentVersion(), pendingInstallVersion, pendingInstallUrl, "", "");
            }
        }
        if (installerPromptOpen) {
            installerPromptOpen = false;
            emitUpdate("retry", "Update prompt closed. Tap Install update to try again.", currentVersion(), pendingInstallVersion, pendingInstallUrl, "", "");
        }
        if (web != null) {
            ui.postDelayed(() -> {
                Profile p = profile();
                emit(deviceJson(p));
                exec.submit(() -> checkAdbStateQuiet());
            }, 800);
        }
    }

    @Override
    protected void onDestroy() {
        try {
            if (rootProc != null) rootProc.destroy();
        } catch (Exception ignored) {
        }
        exec.shutdownNow();
        if (web != null) {
            web.removeJavascriptInterface("Android");
            web.destroy();
        }
        super.onDestroy();
    }

    private void copyAsset(String name, File dst) {
        try (InputStream in = getAssets().open(name); OutputStream out = new FileOutputStream(dst)) {
            byte[] buf = new byte[16384];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
        } catch (Exception e) {
            emitLog("asset copy failed: " + e);
        }
    }

    private void emit(JSONObject o) {
        final String js = "window.eurekaEvent(" + o.toString() + ")";
        ui.post(() -> {
            if (web != null) web.evaluateJavascript(js, null);
        });
    }

    private void emitLog(String line) {
        try {
            JSONObject o = new JSONObject();
            o.put("type", "log");
            o.put("text", line == null ? "" : line);
            emit(o);
        } catch (Exception ignored) {
        }
    }

    private void emitStatus(String type, String state, String text, boolean ok) {
        try {
            JSONObject o = new JSONObject();
            o.put("type", type);
            o.put("state", state);
            o.put("text", text);
            o.put("ok", ok);
            emit(o);
        } catch (Exception ignored) {
        }
    }

    private JSONObject deviceJson(Profile p) {
        JSONObject o = new JSONObject();
        try {
            o.put("type", "device");
            o.put("device", p.device);
            o.put("model", p.model);
            o.put("build", p.build);
            o.put("kernel", p.kernel);
            o.put("release", p.release);
            o.put("profile", p.key);
            o.put("label", p.label);
            o.put("codename", p.codename);
            o.put("expectedBuild", p.expectedBuild);
            o.put("buildOk", p.buildOk);
            o.put("kernelOk", p.kernelOk);
            o.put("supported", p.supported);
            o.put("payloadReady", payloadReady(p));
            o.put("rootRunning", rootRunning);
        } catch (Exception ignored) {
        }
        return o;
    }

    private String sourceFor(String remote, String profileKey) {
        switch (remote) {
            case "wq7x_run":
                return "quest3s".equals(profileKey) ? "quest3s/out/wq7x_run" : "out/wq7x_run";
            case "wq7x_kprobe":
                return "payload/filterprobe2";
            default:
                return "payload/" + remote;
        }
    }

    private boolean payloadReady(Profile p) {
        if (p.key.isEmpty()) return false;
        for (String r : REMOTE_FILES) {
            File f = new File(payloadDir, r);
            if (!f.isFile() || f.length() <= 0) return false;
        }
        return true;
    }

    private boolean downloadOne(String urlStr, File dest) {
        HttpURLConnection conn = null;
        try {
            URL url = new URL(urlStr);
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(20000);
            conn.setReadTimeout(60000);
            conn.setInstanceFollowRedirects(true);
            conn.setRequestProperty("User-Agent", "EureKa.root-Android");
            int code = conn.getResponseCode();
            if (code != 200) throw new IOException("HTTP " + code);
            File tmp = new File(dest.getAbsolutePath() + ".part");
            try (InputStream in = conn.getInputStream(); OutputStream out = new FileOutputStream(tmp)) {
                byte[] buf = new byte[32768];
                int n;
                while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            }
            if (tmp.length() <= 0) throw new IOException("empty file");
            if (dest.exists()) dest.delete();
            if (!tmp.renameTo(dest)) throw new IOException("rename failed");
            return true;
        } catch (Exception e) {
            emitLog("Download failed for " + urlStr + ": " + e.getMessage());
            return false;
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private boolean ensurePayload(Profile p, boolean force) {
        if (p.key.isEmpty()) {
            emitStatus("payload", "error", "Unsupported device; cannot choose payload.", false);
            return false;
        }
        if (payloadBusy) return false;
        payloadBusy = true;
        try {
            if (!force && payloadReady(p)) {
                emitStatus("payload", "ready", "Payload ready (cached).", true);
                return true;
            }
            emitStatus("payload", "downloading", "Downloading payload from GitHub...", false);
            int i = 0;
            for (String remote : REMOTE_FILES) {
                i++;
                File dest = new File(payloadDir, remote);
                String src = sourceFor(remote, p.key);
                emitStatus("payload", "downloading", "Downloading " + remote + " (" + i + "/" + REMOTE_FILES.length + ")", false);
                if (!downloadOne(BASE + src, dest)) {
                    emitStatus("payload", "error", "Download failed at " + remote + ". Check internet and retry.", false);
                    return false;
                }
                emitLog("Downloaded " + remote + " (" + dest.length() + " bytes)");
            }
            emitStatus("payload", "ready", "Payload downloaded from GitHub.", true);
            return true;
        } finally {
            payloadBusy = false;
        }
    }

    private ProcessBuilder adbBuilder(List<String> args) {
        File adbFile = new File(getApplicationInfo().nativeLibraryDir, "libadb.so");
        adbFile.setExecutable(true, false);
        List<String> cmd = new ArrayList<>();
        cmd.add(adbFile.getAbsolutePath());
        cmd.addAll(args);
        ProcessBuilder pb = new ProcessBuilder(cmd);
        pb.redirectErrorStream(true);
        Map<String, String> env = pb.environment();
        File home = new File(getFilesDir(), "home");
        File androidHome = new File(home, ".android");
        androidHome.mkdirs();
        home.mkdirs();
        env.put("HOME", home.getAbsolutePath());
        env.put("ANDROID_USER_HOME", androidHome.getAbsolutePath());
        env.put("ANDROID_ADB_SERVER_PORT", "5038");
        env.put("ADB_MDNS", "0");
        env.put("TMPDIR", getCacheDir().getAbsolutePath());
        return pb;
    }

    private static final class AdbResult {
        int code;
        String out;
    }

    private AdbResult adb(long timeoutMs, String... args) {
        AdbResult r = new AdbResult();
        Process p = null;
        try {
            ProcessBuilder pb = adbBuilder(Arrays.asList(args));
            p = pb.start();
            StringBuilder sb = new StringBuilder();
            BufferedReader br = new BufferedReader(new InputStreamReader(p.getInputStream(), StandardCharsets.UTF_8));
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line).append('\n');
                if (sb.length() > 200000) break;
            }
            boolean done = p.waitFor(timeoutMs, TimeUnit.MILLISECONDS);
            if (!done) {
                p.destroyForcibly();
                r.code = -1;
                r.out = sb + "\n[timeout]";
            } else {
                r.code = p.exitValue();
                r.out = sb.toString();
            }
        } catch (Exception e) {
            r.code = -1;
            r.out = "adb exec error: " + e;
            if (p != null) p.destroyForcibly();
        }
        return r;
    }

    private boolean adbConnected() {
        AdbResult r = adb(12000, "devices");
        for (String line : r.out.split("\\r?\\n")) {
            String l = line.trim();
            if (l.endsWith("\tdevice")) return true;
        }
        return false;
    }

    private void checkRootState() {
        if (!adbConnected()) {
            emitStatus("adb", "disconnected", "Local ADB not connected.", false);
            return;
        }
        String cmd = "echo SU=$(timeout 8 su -c 'id -u' 2>/dev/null | head -n 1); echo AU=$(timeout 8 au -c 'id -u' 2>/dev/null | head -n 1); echo ENF=$(getenforce 2>/dev/null)";
        AdbResult r = adb(20000, "shell", cmd);
        String su = "";
        String au = "";
        String enf = "";
        for (String line : r.out.split("\\r?\\n")) {
            if (line.startsWith("SU=")) su = line.substring(3).trim();
            if (line.startsWith("AU=")) au = line.substring(3).trim();
            if (line.startsWith("ENF=")) enf = line.substring(4).trim();
        }
        boolean root = "0".equals(su) || "0".equals(au);
        try {
            JSONObject o = new JSONObject();
            o.put("type", "root");
            o.put("state", root ? "rooted" : "unrooted");
            o.put("root", root);
            o.put("selinux", enf);
            o.put("text", root ? ("Root active (su=" + su + ", au=" + au + ", SELinux=" + enf + ")") : ("Not rooted (su='" + su + "', au='" + au + "', SELinux=" + enf + ")"));
            emit(o);
        } catch (Exception ignored) {
        }
    }

    private void doPairConnect(String pairPort, String code, String connectPort) {
        emitStatus("adb", "pairing", "Starting local ADB server...", false);
        AdbResult srv = adb(15000, "start-server");
        emitLog(srv.out.trim());
        if (pairPort != null && !pairPort.trim().isEmpty() && code != null && !code.trim().isEmpty()) {
            emitStatus("adb", "pairing", "Pairing with 127.0.0.1:" + pairPort + "...", false);
            AdbResult pr = adb(30000, "pair", "127.0.0.1:" + pairPort.trim(), code.trim());
            emitLog("$ adb pair 127.0.0.1:" + pairPort.trim() + " <code>\n" + pr.out.trim());
        }
        doConnect(connectPort);
    }

    private void doConnect(String connectPort) {
        if (connectPort == null || connectPort.trim().isEmpty()) {
            emitStatus("adb", "error", "Enter the Wireless debugging connect port.", false);
            return;
        }
        emitStatus("adb", "pairing", "Connecting to 127.0.0.1:" + connectPort + "...", false);
        AdbResult cr = adb(30000, "connect", "127.0.0.1:" + connectPort.trim());
        emitLog("$ adb connect 127.0.0.1:" + connectPort.trim() + "\n" + cr.out.trim());
        AdbResult dev = adb(12000, "devices");
        emitLog(dev.out.trim());
        if (adbConnected()) {
            emitStatus("adb", "connected", "Connected to headset ADB on 127.0.0.1:" + connectPort.trim(), true);
            checkRootState();
        } else {
            emitStatus("adb", "error", "ADB connect did not produce a device. Check the port and accept the debugging prompt.", false);
        }
    }

    private void doRoot() {
        if (rootRunning) return;
        Profile p = profile();
        if (!p.supported) {
            emitStatus("root", "error", "Unsupported build/kernel. Expected " + p.expectedBuild + " / " + EXPECTED_KERNEL + ".", false);
            return;
        }
        if (!payloadReady(p)) {
            emitLog("Payload missing; downloading from GitHub first...");
            if (!ensurePayload(p, false)) {
                emitStatus("root", "error", "Payload unavailable. Check internet and retry.", false);
                return;
            }
        }
        if (!adbConnected()) {
            emitStatus("root", "error", "Local ADB not connected. Use Connect first.", false);
            return;
        }
        rootRunning = true;
        emitStatus("root", "running", "Pushing payload and starting Cranberry...", false);
        try {
            for (String remote : REMOTE_FILES) {
                File f = new File(payloadDir, remote);
                emitLog("Pushing " + remote + "...");
                AdbResult pr = adb(60000, "push", f.getAbsolutePath(), "/data/local/tmp/" + remote);
                if (pr.code != 0 || pr.out.toLowerCase(Locale.ROOT).contains("error")) {
                    emitLog(pr.out.trim());
                    throw new IOException("adb push failed for " + remote);
                }
            }
            AdbResult sp = adb(30000, "push", rootScriptLocal.getAbsolutePath(), "/data/local/tmp/eureka_root.sh");
            if (sp.code != 0) {
                emitLog(sp.out.trim());
                throw new IOException("adb push failed for eureka_root.sh");
            }
            emitLog("Payload staged on /data/local/tmp. Launching root chain...");
            ProcessBuilder pb = adbBuilder(Arrays.asList("shell", "sh", "/data/local/tmp/eureka_root.sh", p.key));
            Process proc = pb.start();
            rootProc = proc;
            BufferedReader br = new BufferedReader(new InputStreamReader(proc.getInputStream(), StandardCharsets.UTF_8));
            String line;
            while ((line = br.readLine()) != null) emitLog(line);
            int code = proc.waitFor();
            rootProc = null;
            rootRunning = false;
            emitLog("Root process exited with code " + code);
            if (code == 0) emitStatus("root", "ok", "Root chain finished. Verifying...", true);
            else emitStatus("root", "error", "Root chain ended with code " + code + ". See console.", false);
            checkRootState();
        } catch (Exception e) {
            rootRunning = false;
            rootProc = null;
            emitLog("Root error: " + e);
            emitStatus("root", "error", "Root error: " + e.getMessage(), false);
        }
    }

    private void doUnroot() {
        if (rootRunning) return;
        if (!adbConnected()) {
            emitStatus("root", "error", "Local ADB not connected. Use Connect first.", false);
            return;
        }
        rootRunning = true;
        emitStatus("root", "running", "Checking root state before unroot...", false);
        try {
            AdbResult chk = adb(15000, "shell", "echo SU=$(timeout 8 su -c 'id -u' 2>/dev/null | head -n 1); echo AU=$(timeout 8 au -c 'id -u' 2>/dev/null | head -n 1)");
            String su = "", au = "";
            for (String line : chk.out.split("\\r?\\n")) {
                if (line.startsWith("SU=")) su = line.substring(3).trim();
                if (line.startsWith("AU=")) au = line.substring(3).trim();
            }
            if (!"0".equals(su) && !"0".equals(au)) {
                rootRunning = false;
                emitStatus("root", "unrooted", "Headset is not rooted; nothing to unroot.", false);
                return;
            }
            emitStatus("root", "running", "Unrooting headset (live, no reboot)...", false);
            emitLog("Pushing unroot cleanup scripts...");
            AdbResult p1 = adb(30000, "push", unrootCleanupLocal.getAbsolutePath(), "/data/local/tmp/eureka_unroot_cleanup.sh");
            AdbResult p2 = adb(30000, "push", unrootProbeLocal.getAbsolutePath(), "/data/local/tmp/eureka_unroot_probe.sh");
            if (p1.code != 0 || p2.code != 0) throw new IOException("adb push failed for unroot scripts");
            emitLog("Running cleanup as root...");
            AdbResult cl = adb(180000, "shell", "su -c 'sh /data/local/tmp/eureka_unroot_cleanup.sh'");
            for (String line : cl.out.split("\\r?\\n")) emitLog(line);
            emitLog("Running plain-ADB verification probe...");
            AdbResult pr = adb(60000, "shell", "sh /data/local/tmp/eureka_unroot_probe.sh");
            for (String line : pr.out.split("\\r?\\n")) emitLog(line);
            adb(8000, "shell", "rm -f /data/local/tmp/eureka_unroot_cleanup.sh /data/local/tmp/eureka_unroot_probe.sh");
            boolean cleanupDone = cl.out.contains("__HX_STAGE_DONE__=4");
            boolean probeDone = pr.out.contains("__HX_UPROBE_DONE__=1");
            boolean mountClean = pr.out.contains("__HX_MOUNTCOUNT__=0");
            boolean pkgClean = pr.out.contains("__HX_PKG_LEFT__=0");
            boolean filesClean = !pr.out.contains("__HX_LEFT__=");
            boolean procsClean = !pr.out.contains("__HX_LEFTPROC__=");
            rootRunning = false;
            if (cleanupDone && probeDone && mountClean && pkgClean && filesClean && procsClean) {
                emitStatus("root", "ok", "Unroot complete. SELinux back to Enforcing; su/au removed.", true);
            } else {
                emitStatus("root", "error", "Unroot finished but verification found leftovers. Run Unroot again or reboot.", false);
            }
            checkRootState();
        } catch (Exception e) {
            rootRunning = false;
            emitLog("Unroot error: " + e);
            emitStatus("root", "error", "Unroot error: " + e.getMessage(), false);
        }
    }

    private void doCommand(String cmd) {
        if (cmd == null || cmd.trim().isEmpty()) return;
        if (!adbConnected()) {
            emitLog("No local ADB connection.");
            return;
        }
        emitLog("$ adb shell " + cmd);
        AdbResult r = adb(30000, "shell", cmd);
        for (String line : r.out.split("\\r?\\n")) emitLog(line);
        if (r.code != 0) emitLog("[exit " + r.code + "]");
    }

    private void doLed(int r, int g, int b) {
        if (!adbConnected()) {
            emitLog("No local ADB connection.");
            return;
        }
        String cmd = "echo " + r + " > /sys/class/leds/red/brightness 2>/dev/null; echo " + g + " > /sys/class/leds/green/brightness 2>/dev/null; echo " + b + " > /sys/class/leds/blue/brightness 2>/dev/null; echo LED_SET";
        AdbResult res = adb(12000, "shell", cmd);
        emitLog("LED -> rgb(" + r + "," + g + "," + b + "): " + res.out.trim());
    }

    private void doReboot() {
        if (!adbConnected()) {
            emitLog("No local ADB connection.");
            return;
        }
        emitLog("Rebooting headset...");
        adb(8000, "reboot");
    }

    private String currentVersion() {
        try {
            return getPackageManager().getPackageInfo(getPackageName(), 0).versionName;
        } catch (Exception e) {
            return "0";
        }
    }

    private static int compareVersions(String a, String b) {
        try {
            String[] pa = a.replaceFirst("^[vV]", "").split("[^0-9]+");
            String[] pb = b.replaceFirst("^[vV]", "").split("[^0-9]+");
            int n = Math.max(pa.length, pb.length);
            for (int i = 0; i < n; i++) {
                int x = i < pa.length && !pa[i].isEmpty() ? Integer.parseInt(pa[i]) : 0;
                int y = i < pb.length && !pb[i].isEmpty() ? Integer.parseInt(pb[i]) : 0;
                if (x != y) return x < y ? -1 : 1;
            }
            return 0;
        } catch (Exception e) {
            return a.compareToIgnoreCase(b);
        }
    }

    private void emitUpdate(String state, String text, String current, String latest, String apkUrl, String htmlUrl, String notes) {
        try {
            JSONObject o = new JSONObject();
            o.put("type", "update");
            o.put("state", state);
            o.put("text", text == null ? "" : text);
            o.put("current", current == null ? "" : current);
            o.put("latest", latest == null ? "" : latest);
            o.put("url", apkUrl == null ? "" : apkUrl);
            o.put("htmlUrl", htmlUrl == null ? "" : htmlUrl);
            o.put("notes", notes == null ? "" : notes);
            emit(o);
        } catch (Exception ignored) {
        }
    }

    private void checkForUpdates() {
        String current = currentVersion();
        emitUpdate("checking", "Checking GitHub for updates...", current, "", "", "", "");
        HttpURLConnection conn = null;
        try {
            URL url = new URL("https://api.github.com/repos/renumeration/EureKa.root/releases/latest");
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(15000);
            conn.setReadTimeout(20000);
            conn.setRequestProperty("User-Agent", "EureKa.root-Android/" + current);
            conn.setRequestProperty("Accept", "application/vnd.github+json");
            int code = conn.getResponseCode();
            InputStream stream = code >= 200 && code < 300 ? conn.getInputStream() : conn.getErrorStream();
            StringBuilder sb = new StringBuilder();
            if (stream != null) {
                BufferedReader br = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8));
                String line;
                while ((line = br.readLine()) != null) sb.append(line).append('\n');
                br.close();
            }
            if (code != 200) {
                emitUpdate("error", "Update check failed (HTTP " + code + ").", current, "", "", "", "");
                return;
            }
            JSONObject j = new JSONObject(sb.toString());
            String tag = j.optString("tag_name", "");
            String htmlUrl = j.optString("html_url", "");
            String notes = j.optString("body", "");
            if (notes.length() > 1800) notes = notes.substring(0, 1800) + "...";
            String apkUrl = "";
            JSONArray assets = j.optJSONArray("assets");
            if (assets != null) {
                for (int i = 0; i < assets.length(); i++) {
                    JSONObject a = assets.getJSONObject(i);
                    String name = a.optString("name", "");
                    if (name.toLowerCase(Locale.ROOT).endsWith(".apk")) {
                        apkUrl = a.optString("browser_download_url", "");
                        if (!apkUrl.isEmpty()) break;
                    }
                }
            }
            if (tag.isEmpty()) {
                emitUpdate("error", "GitHub returned a release without a tag.", current, "", "", htmlUrl, notes);
                return;
            }
            if (compareVersions(tag, current) > 0 && !apkUrl.isEmpty()) {
                emitUpdate("available", "Update available: " + tag, current, tag, apkUrl, htmlUrl, notes);
            } else if (compareVersions(tag, current) > 0) {
                emitUpdate("error", "New release " + tag + " has no APK asset.", current, tag, "", htmlUrl, notes);
            } else {
                emitUpdate("uptodate", "You're up to date (" + current + ").", current, tag, "", htmlUrl, notes);
            }
        } catch (Exception e) {
            emitUpdate("error", "Update check failed: " + e.getMessage(), current, "", "", "", "");
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private void doDownloadUpdate(String url, String version) {
        if (awaitingInstallPermission && !pendingInstallUri.isEmpty()) {
            emitUpdate("permission", "Allow EureKA.root to install apps, then return — the update prompt will open.", currentVersion(), pendingInstallVersion, pendingInstallUrl, "", "");
            openInstallPermissionSettings();
            return;
        }
        String targetVersion = version == null ? "" : version;
        if (!pendingInstallUri.isEmpty() && targetVersion.equals(pendingInstallVersion)) {
            launchUpdateInstaller(Uri.parse(pendingInstallUri), pendingInstallVersion, pendingInstallUrl);
            return;
        }
        pendingInstallUri = "";
        emitLog("Downloading update " + version + " from GitHub...");
        try {
            DownloadManager dm = (DownloadManager) getSystemService(Context.DOWNLOAD_SERVICE);
            DownloadManager.Request req = new DownloadManager.Request(Uri.parse(url));
            String safeVer = version == null ? "latest" : version.replaceAll("[^0-9A-Za-z._-]", "_");
            req.setTitle("EureKa.root " + version);
            req.setDescription("EureKa.root update from GitHub");
            req.setMimeType("application/vnd.android.package-archive");
            req.setNotificationVisibility(DownloadManager.Request.VISIBILITY_VISIBLE_NOTIFY_COMPLETED);
            req.setDestinationInExternalPublicDir(Environment.DIRECTORY_DOWNLOADS, "EureKa.root-" + safeVer + ".apk");
            long id = dm.enqueue(req);
            emitLog("Download started (ID " + id + "). The Android update prompt opens when it finishes.");
            emitUpdate("downloading", "Downloading update — the Android installer will open automatically.", currentVersion(), version, url, "", "");
            Thread watcher = new Thread(() -> awaitUpdateAndLaunchInstaller(id, version, url), "eureka-update-installer");
            watcher.setDaemon(true);
            watcher.start();
        } catch (Exception e) {
            emitLog("DownloadManager failed: " + e + "; opening release page in browser.");
            doOpenUrl(url);
            emitUpdate("error", "Download could not start automatically; opened in browser instead.", currentVersion(), version, url, "", "");
        }
    }

    private void awaitUpdateAndLaunchInstaller(long downloadId, String version, String url) {
        DownloadManager dm = (DownloadManager) getSystemService(Context.DOWNLOAD_SERVICE);
        long deadline = System.currentTimeMillis() + 20L * 60L * 1000L;
        while (System.currentTimeMillis() < deadline) {
            Cursor c = null;
            try {
                c = dm.query(new DownloadManager.Query().setFilterById(downloadId));
                if (c != null && c.moveToFirst()) {
                    int status = c.getInt(c.getColumnIndexOrThrow(DownloadManager.COLUMN_STATUS));
                    if (status == DownloadManager.STATUS_SUCCESSFUL) {
                        Uri uri = dm.getUriForDownloadedFile(downloadId);
                        if (uri == null) {
                            emitUpdate("error", "Update downloaded, but the installer could not open it. Check Downloads.", currentVersion(), version, url, "", "");
                            return;
                        }
                        pendingInstallVersion = version == null ? "" : version;
                        pendingInstallUrl = url == null ? "" : url;
                        pendingInstallUri = uri.toString();
                        if (!getPackageManager().canRequestPackageInstalls()) {
                            awaitingInstallPermission = true;
                            emitLog("Install permission needed; opening Android settings.");
                            emitUpdate("permission", "Allow EureKA.root to install apps, then return — the update prompt will open.", currentVersion(), version, url, "", "");
                            openInstallPermissionSettings();
                            return;
                        }
                        launchUpdateInstaller(uri, version, url);
                        return;
                    }
                    if (status == DownloadManager.STATUS_FAILED) {
                        int reason = c.getInt(c.getColumnIndexOrThrow(DownloadManager.COLUMN_REASON));
                        emitUpdate("error", "Update download failed (reason " + reason + "). Tap Install update to retry.", currentVersion(), version, url, "", "");
                        return;
                    }
                }
            } catch (Exception e) {
                emitLog("Update watcher error: " + e);
            } finally {
                if (c != null) c.close();
            }
            try {
                Thread.sleep(700L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
        emitUpdate("error", "Update download timed out. Check Downloads or tap Install update to retry.", currentVersion(), version, url, "", "");
    }

    private void openInstallPermissionSettings() {
        ui.post(() -> {
            try {
                Intent i = new Intent(Settings.ACTION_MANAGE_UNKNOWN_APP_SOURCES, Uri.parse("package:" + getPackageName()));
                i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                startActivity(i);
            } catch (Exception e) {
                try {
                    Intent i = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.parse("package:" + getPackageName()));
                    i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    startActivity(i);
                } catch (Exception e2) {
                    emitLog("Could not open install permission settings: " + e2);
                    emitUpdate("error", "Enable 'Install unknown apps' for EureKA.root in Android Settings, then tap Install update again.", currentVersion(), pendingInstallVersion, pendingInstallUrl, "", "");
                }
            }
        });
    }

    private void launchUpdateInstaller(Uri apkUri, String version, String url) {
        awaitingInstallPermission = false;
        installerPromptOpen = true;
        ui.post(() -> {
            try {
                Intent i = new Intent(Intent.ACTION_VIEW);
                i.setDataAndType(apkUri, "application/vnd.android.package-archive");
                i.addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION | Intent.FLAG_ACTIVITY_NEW_TASK);
                startActivity(i);
                emitLog("Android update prompt opened for EureKA.root " + version + ".");
                emitUpdate("installing", "Android update prompt opened — confirm to update EureKA.root.", currentVersion(), version, url, "", "");
            } catch (Exception e) {
                installerPromptOpen = false;
                emitLog("Android installer could not open: " + e);
                emitUpdate("error", "Android installer could not open. Opening the release page instead.", currentVersion(), version, url, "", "");
                doOpenUrl(url);
            }
        });
    }

    private void doOpenUrl(String url) {
        if (url == null || url.isEmpty()) return;
        ui.post(() -> {
            try {
                Intent i = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
                i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                startActivity(i);
            } catch (Exception e) {
                emitLog("Could not open URL: " + e);
            }
        });
    }

    private boolean tryOpenSettingsIntent(Intent intent, String settingsPackage, String disabledActivity) {
        try {
            ResolveInfo ri = getPackageManager().resolveActivity(intent, 0);
            ActivityInfo ai = ri == null ? null : ri.activityInfo;
            if (ai == null || !settingsPackage.equals(ai.packageName) || !ai.exported || disabledActivity.equals(ai.name)) return false;
            startActivity(intent);
            return true;
        } catch (RuntimeException e) {
            return false;
        }
    }

    private void openWirelessDebuggingSettings() {
        final String SETTINGS = "com.android.settings";
        final String DISABLED = "com.android.settings.development.DevelopmentSettingsDisabledActivity";
        final int FLAGS = Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_CLEAR_TOP;

        Bundle args = new Bundle();
        args.putString(":settings:fragment_args_key", "toggle_adb_wireless");
        Intent highlight = new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS)
                .setPackage(SETTINGS)
                .putExtra(":settings:show_fragment_args", args)
                .addFlags(FLAGS);
        if (tryOpenSettingsIntent(highlight, SETTINGS, DISABLED)) {
            emitLog("Opened Android Settings at the Wireless debugging entry.");
            return;
        }

        Intent tile = new Intent("android.service.quicksettings.action.QS_TILE_PREFERENCES")
                .setPackage(SETTINGS)
                .putExtra(Intent.EXTRA_COMPONENT_NAME,
                        new ComponentName(SETTINGS, SETTINGS + ".development.qstile.DevelopmentTiles$WirelessDebugging"))
                .addFlags(FLAGS);
        if (tryOpenSettingsIntent(tile, SETTINGS, DISABLED)) {
            emitLog("Opened Android Settings at Wireless debugging.");
            return;
        }

        try {
            startActivity(new Intent(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS).addFlags(FLAGS));
            emitLog("Opened Developer options. Select Wireless debugging.");
        } catch (Exception e) {
            try {
                startActivity(new Intent(Settings.ACTION_SETTINGS).addFlags(FLAGS));
                emitLog("Opened Android Settings. Go to System -> Developer options -> Wireless debugging.");
            } catch (Exception e2) {
                emitLog("Could not open Android Settings: " + e2);
            }
        }
    }

    private void emitTweak(String type, String state, String text) {
        try {
            JSONObject o = new JSONObject();
            o.put("type", type);
            o.put("state", state);
            o.put("text", text == null ? "" : text);
            emit(o);
        } catch (Exception ignored) {
        }
    }

    private boolean rootAvailable() {
        AdbResult r = adb(15000, "shell", "echo SU=$(timeout 8 su -c 'id -u' 2>/dev/null | head -n 1); echo AU=$(timeout 8 au -c 'id -u' 2>/dev/null | head -n 1)");
        return r.out.contains("SU=0") || r.out.contains("AU=0");
    }

    private File stageLocalScript(String name, String script) throws IOException {
        File f = new File(getFilesDir(), name);
        try (OutputStream out = new FileOutputStream(f)) {
            out.write(script.getBytes(StandardCharsets.UTF_8));
        }
        return f;
    }

    private AdbResult runScript(String name, String script, boolean asRoot, long timeoutMs) throws IOException {
        File f = stageLocalScript(name, script);
        String remote = "/data/local/tmp/" + name;
        AdbResult p = adb(20000, "push", f.getAbsolutePath(), remote);
        if (p.code != 0) throw new IOException("adb push failed for " + name);
        AdbResult r;
        if (asRoot) {
            r = adb(timeoutMs, "shell", "su -c 'sh " + remote + "'");
            if (!r.out.contains("__HX_")) {
                AdbResult r2 = adb(timeoutMs, "shell", "au -c 'sh " + remote + "'");
                if (r2.out.contains("__HX_")) r = r2;
            }
        } else {
            r = adb(timeoutMs, "shell", "sh " + remote);
        }
        adb(8000, "shell", "rm -f " + remote);
        return r;
    }

    private AdbResult runRootScript(String name, String script, long timeoutMs) throws IOException {
        return runScript(name, script, true, timeoutMs);
    }

    private AdbResult runShellScript(String name, String script, long timeoutMs) throws IOException {
        return runScript(name, script, false, timeoutMs);
    }

    private String readAssetText(String name) throws IOException {
        try (InputStream in = getAssets().open(name)) {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int n;
            while ((n = in.read(buf)) > 0) bos.write(buf, 0, n);
            return bos.toString("UTF-8");
        }
    }

    private void checkDomainBlock() {
        if (!adbConnected()) {
            emitTweak("domain", "off", "ADB not connected.");
            return;
        }
        AdbResult r = adb(12000, "shell", "M=$(grep -c ' /system/etc/hosts ' /proc/self/mountinfo 2>/dev/null); F=$(head -n 1 /system/etc/hosts 2>/dev/null); C=$(grep -c '^0.0.0.0 ' /system/etc/hosts 2>/dev/null); echo M=$M; echo F=$F; echo C=$C");
        String m = "", f = "", c = "0";
        for (String line : r.out.split("\\r?\\n")) {
            if (line.startsWith("M=")) m = line.substring(2).trim();
            if (line.startsWith("F=")) f = line.substring(2).trim();
            if (line.startsWith("C=")) c = line.substring(2).trim();
        }
        if ("1".equals(m) && f.contains("EureKa.root Domain Blocker")) {
            emitTweak("domain", "on", "Domain Blocker active — " + c + " domains blocked.");
        } else if ("1".equals(m)) {
            emitTweak("domain", "foreign", "Another hosts mount is active; EureKa.root will not touch it.");
        } else {
            emitTweak("domain", "off", "Domain Blocker is off.");
        }
    }

    private void applyDomainBlock(String selectedIndices, String customText) {
        if (!adbConnected()) {
            emitTweak("domain", "error", "ADB not connected.");
            return;
        }
        if (!rootAvailable()) {
            emitTweak("domain", "error", "Root is required. Root the headset first.");
            return;
        }
        emitTweak("domain", "working", "Building hosts file...");
        try {
            JSONObject list = new JSONObject(readAssetText("blocklists.json"));
            JSONArray cats = list.getJSONArray("categories");
            java.util.LinkedHashSet<String> domains = new java.util.LinkedHashSet<>();
            if (selectedIndices != null && !selectedIndices.trim().isEmpty()) {
                for (String s : selectedIndices.split(",")) {
                    int idx;
                    try { idx = Integer.parseInt(s.trim()); } catch (Exception e) { continue; }
                    if (idx >= 0 && idx < cats.length()) {
                        JSONObject cat = cats.getJSONObject(idx);
                        JSONArray ds = cat.getJSONArray("domains");
                        for (int i = 0; i < ds.length(); i++) domains.add(ds.getString(i));
                    }
                }
            }
            if (customText != null) {
                for (String raw : customText.split("[,\\s]+")) {
                    String d = raw.trim().toLowerCase(Locale.ROOT);
                    if (d.isEmpty()) continue;
                    d = d.replaceFirst("^https?://", "").replaceAll("/.*$", "");
                    if (d.matches("^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$") && d.contains(".")) domains.add(d);
                }
            }
            if (domains.isEmpty()) {
                emitTweak("domain", "error", "Select at least one category or add a custom domain.");
                return;
            }
            StringBuilder hosts = new StringBuilder();
            hosts.append("# EureKa.root Domain Blocker\n");
            hosts.append("# Built from the Singularity hosts categories.\n");
            hosts.append("127.0.0.1 localhost\n");
            hosts.append("::1 ip6-localhost\n");
            for (String d : domains) hosts.append("0.0.0.0 ").append(d).append('\n');
            File local = new File(getFilesDir(), "eureka_hosts_stage");
            try (OutputStream out = new FileOutputStream(local)) {
                out.write(hosts.toString().getBytes(StandardCharsets.UTF_8));
            }
            AdbResult p = adb(20000, "push", local.getAbsolutePath(), "/data/local/tmp/eureka_hosts_stage");
            if (p.code != 0) throw new IOException("adb push failed for hosts stage");
            String script =
                    "if [ ! -f /data/local/tmp/eureka_hosts_stage ]; then echo __HX_FAIL__=staged-hosts-missing; exit 0; fi\n" +
                    "if grep -q ' /system/etc/hosts ' /proc/self/mountinfo 2>/dev/null; then\n" +
                    "  if ! head -n 1 /system/etc/hosts 2>/dev/null | grep -q 'EureKa.root Domain Blocker'; then echo __HX_FAIL__=foreign-hosts-mount; exit 0; fi\n" +
                    "fi\n" +
                    "mkdir -p /data/adb/eureka || { echo __HX_FAIL__=mkdir; exit 0; }\n" +
                    "rm -f /data/adb/eureka/hosts\n" +
                    "cp /data/local/tmp/eureka_hosts_stage /data/adb/eureka/hosts || { echo __HX_FAIL__=copy; exit 0; }\n" +
                    "chmod 644 /data/adb/eureka/hosts 2>/dev/null\n" +
                    "chown root:root /data/adb/eureka/hosts 2>/dev/null\n" +
                    "rm -f /data/local/tmp/eureka_hosts_stage\n" +
                    "umount -l /system/etc/hosts 2>/dev/null\n" +
                    "mount -o bind /data/adb/eureka/hosts /system/etc/hosts || { echo __HX_FAIL__=bind-mount; exit 0; }\n" +
                    "echo __HX_MOUNTED__=1\n" +
                    "echo \"__HX_COUNT__=$(grep -c '^0.0.0.0 ' /system/etc/hosts 2>/dev/null)\"\n";
            AdbResult r = runRootScript("eureka_hosts_apply.sh", script, 45000);
            for (String line : r.out.split("\\r?\\n")) emitLog(line);
            if (r.out.contains("__HX_MOUNTED__=1") && !r.out.contains("__HX_FAIL__=")) {
                emitTweak("domain", "on", "Domain Blocker active — " + domains.size() + " domains blocked.");
            } else {
                emitTweak("domain", "error", "Domain Blocker failed: " + r.out.trim());
            }
        } catch (Exception e) {
            emitTweak("domain", "error", "Domain Blocker error: " + e.getMessage());
        }
    }

    private void disableDomainBlock() {
        if (!adbConnected()) {
            emitTweak("domain", "error", "ADB not connected.");
            return;
        }
        if (!rootAvailable()) {
            emitTweak("domain", "error", "Root is required.");
            return;
        }
        try {
            String script =
                    "if grep -q ' /system/etc/hosts ' /proc/self/mountinfo 2>/dev/null; then\n" +
                    "  if head -n 1 /system/etc/hosts 2>/dev/null | grep -q 'EureKa.root Domain Blocker'; then\n" +
                    "    umount -l /system/etc/hosts 2>/dev/null\n" +
                    "    echo __HX_UNMOUNTED__=1\n" +
                    "  else\n" +
                    "    echo __HX_FAIL__=foreign-hosts-mount; exit 0\n" +
                    "  fi\n" +
                    "fi\n" +
                    "rm -f /data/adb/eureka/hosts 2>/dev/null\n" +
                    "rmdir /data/adb/eureka 2>/dev/null\n" +
                    "echo __HX_DOMAIN_OFF__=1\n";
            AdbResult r = runRootScript("eureka_hosts_off.sh", script, 30000);
            for (String line : r.out.split("\\r?\\n")) emitLog(line);
            if (r.out.contains("__HX_DOMAIN_OFF__=1")) emitTweak("domain", "off", "Domain Blocker disabled.");
            else emitTweak("domain", "error", "Domain Blocker turn-off failed: " + r.out.trim());
        } catch (Exception e) {
            emitTweak("domain", "error", "Domain Blocker error: " + e.getMessage());
        }
    }

    private void checkOtaBlock() {
        if (!adbConnected()) {
            emitTweak("ota", "error", "ADB not connected.");
            return;
        }
        try {
            String script = readAssetText("ota_status.sh");
            AdbResult r;
            if (rootAvailable()) {
                r = runRootScript("eureka_ota_status.sh", script, 20000);
                if (!r.out.contains("__HX_OTA_STATUS__=1")) {
                    r = runShellScript("eureka_ota_status.sh", script, 20000);
                }
            } else {
                r = runShellScript("eureka_ota_status.sh", script, 20000);
            }
            if (!r.out.contains("__HX_OTA_STATUS__=1")) {
                emitTweak("ota", "error", "OTA status check failed: " + r.out.trim());
                return;
            }
            String upi = "0", upd = "0", nuxi = "0", nuxd = "0", guard = "0", root = "0", uec = "0";
            String url = "", dl = "", otaoff = "", defer = "", app = "", shut = "";
            for (String line : r.out.split("\\r?\\n")) {
                if (line.startsWith("UPI=")) upi = line.substring(4).trim();
                else if (line.startsWith("UPD=")) upd = line.substring(4).trim();
                else if (line.startsWith("NUXI=")) nuxi = line.substring(5).trim();
                else if (line.startsWith("NUXD=")) nuxd = line.substring(5).trim();
                else if (line.startsWith("GUARD=")) guard = line.substring(6).trim();
                else if (line.startsWith("ROOT=")) root = line.substring(5).trim();
                else if (line.startsWith("UEC=")) uec = line.substring(4).trim();
                else if (line.startsWith("URL=")) url = line.substring(4).trim();
                else if (line.startsWith("DL=")) dl = line.substring(3).trim();
                else if (line.startsWith("OTAOFF=")) otaoff = line.substring(7).trim();
                else if (line.startsWith("DEFER=")) defer = line.substring(6).trim();
                else if (line.startsWith("APP=")) app = line.substring(4).trim();
                else if (line.startsWith("SHUT=")) shut = line.substring(5).trim();
            }
            boolean rootOn = "1".equals(root);
            boolean upInstalled = "1".equals(upi);
            boolean upDisabled = "1".equals(upd);
            boolean nuxInstalled = "1".equals(nuxi);
            boolean nuxDisabled = "1".equals(nuxd);
            boolean upOk = !upInstalled || upDisabled;
            boolean nuxOk = !nuxInstalled || nuxDisabled;
            boolean guardOn = "1".equals(guard);
            boolean uecOk = "1".equals(uec);
            boolean urlAny = url.contains("127.0.0.1") || dl.contains("127.0.0.1");
            boolean urlBlocked = url.contains("127.0.0.1") && dl.contains("127.0.0.1");
            boolean autoBlocked = "1".equals(otaoff);
            boolean prefsBlocked = "999999999999".equals(lastInteger(defer))
                    && "0".equals(lastInteger(app))
                    && "0".equals(lastInteger(shut));
            boolean prefsTouched = "999999999999".equals(lastInteger(defer))
                    || "0".equals(lastInteger(app))
                    || "0".equals(lastInteger(shut));
            boolean full = urlBlocked && autoBlocked && upOk && nuxOk && (!rootOn || prefsBlocked);
            boolean any = urlAny || autoBlocked || (rootOn && prefsTouched) || guardOn
                    || (upInstalled && upDisabled) || (nuxInstalled && nuxDisabled);
            String state = full ? "on" : (any ? "partial" : "off");
            StringBuilder summary = new StringBuilder();
            summary.append("URLs: ").append(urlBlocked ? "127.0.0.1" : (urlAny ? "partly redirected" : "stock"));
            summary.append(" | auto-OTA: ").append(autoBlocked ? "off" : "stock");
            summary.append(" | prefs: ");
            if (rootOn) summary.append(prefsBlocked ? "defer/app/shutdown off" : "not fully set");
            else summary.append("unreadable (root offline)");
            summary.append(" | updater pkg: ").append(pkgState(upInstalled, upDisabled));
            summary.append(" | NUX pkg: ").append(pkgState(nuxInstalled, nuxDisabled));
            summary.append(" | live guard: ").append(guardOn ? "running" : "off");
            if (!guardOn && !uecOk) summary.append(" (update_engine_client unavailable)");
            String text;
            if (full) text = "OTA Update Blocker active. " + summary;
            else if (any) text = "OTA Update Blocker partial. " + summary;
            else text = "OTA Update Blocker off. " + summary;
            if (full && !guardOn && uecOk) text += " Live guard not running; reapply Block updates to rearm it.";
            else if (!full && any) text += " Reapply Block updates to restore the missing layers.";
            emitTweak("ota", state, text);
        } catch (Exception e) {
            emitTweak("ota", "error", "OTA status error: " + e.getMessage());
        }
    }

    private static String pkgState(boolean installed, boolean disabled) {
        if (!installed) return "not installed";
        return disabled ? "disabled" : "ENABLED";
    }

    private static String lastInteger(String s) {
        if (s == null) return "";
        Matcher m = INTEGER.matcher(s);
        String last = "";
        while (m.find()) last = m.group();
        return last;
    }

    private void applyOtaBlock() {
        if (!adbConnected()) {
            emitTweak("ota", "error", "ADB not connected.");
            return;
        }
        if (!rootAvailable()) {
            emitTweak("ota", "error", "Root is required. Root the headset first.");
            return;
        }
        emitTweak("ota", "working", "Applying OTA block and arming live guard...");
        try {
            AdbResult gp = adb(20000, "push", otaGuardLocal.getAbsolutePath(), "/data/local/tmp/eureka_ota_guard.stage");
            if (gp.code != 0) emitLog("Live guard push failed: " + gp.out.trim());
            AdbResult r = runRootScript("eureka_ota_block.sh", readAssetText("ota_block.sh"), 60000);
            for (String line : r.out.split("\\r?\\n")) emitLog(line);
            if (r.out.contains("__HX_OTA_OK__=1")) {
                checkOtaBlock();
            } else {
                emitTweak("ota", "error", "OTA blocker incomplete: " + r.out.trim());
            }
        } catch (Exception e) {
            emitTweak("ota", "error", "OTA blocker error: " + e.getMessage());
        }
    }

    private void restoreOtaBlock() {
        if (!adbConnected()) {
            emitTweak("ota", "error", "ADB not connected.");
            return;
        }
        if (!rootAvailable()) {
            emitTweak("ota", "error", "Root is required.");
            return;
        }
        emitTweak("ota", "working", "Stopping live guard and restoring OTA updates...");
        try {
            AdbResult r = runRootScript("eureka_ota_restore.sh", readAssetText("ota_restore.sh"), 60000);
            for (String line : r.out.split("\\r?\\n")) emitLog(line);
            if (r.out.contains("__HX_OTA_OK__=1")) {
                checkOtaBlock();
            } else {
                emitTweak("ota", "error", "OTA restore failed: " + r.out.trim());
            }
        } catch (Exception e) {
            emitTweak("ota", "error", "OTA restore error: " + e.getMessage());
        }
    }

    private final class Bridge {
        @JavascriptInterface
        public void init() {
            Profile p = profile();
            emit(deviceJson(p));
            exec.submit(() -> {
                checkAdbStateQuiet();
                if (p.supported) ensurePayload(p, false);
                checkForUpdates();
            });
        }

        @JavascriptInterface
        public String getDeviceInfo() {
            return deviceJson(profile()).toString();
        }

        @JavascriptInterface
        public void downloadPayload() {
            exec.submit(() -> ensurePayload(profile(), true));
        }

        @JavascriptInterface
        public void pairConnect(String pairPort, String code, String connectPort) {
            exec.submit(() -> doPairConnect(pairPort, code, connectPort));
        }

        @JavascriptInterface
        public void connectOnly(String connectPort) {
            exec.submit(() -> {
                AdbResult srv = adb(15000, "start-server");
                emitLog(srv.out.trim());
                doConnect(connectPort);
            });
        }

        @JavascriptInterface
        public void openWirelessSettings() {
            ui.post(MainActivity.this::openWirelessDebuggingSettings);
        }

        @JavascriptInterface
        public void openWirelessDebugging() {
            ui.post(MainActivity.this::openWirelessDebuggingSettings);
        }

        @JavascriptInterface
        public void rootStart() {
            exec.submit(MainActivity.this::doRoot);
        }

        @JavascriptInterface
        public void rootStop() {
            Process p = rootProc;
            if (p != null) {
                p.destroy();
                emitLog("Root process cancel requested.");
            }
        }

        @JavascriptInterface
        public void refreshRoot() {
            exec.submit(MainActivity.this::checkRootState);
        }

        @JavascriptInterface
        public void unrootStart() {
            exec.submit(MainActivity.this::doUnroot);
        }

        @JavascriptInterface
        public void runCommand(String cmd) {
            exec.submit(() -> doCommand(cmd));
        }

        @JavascriptInterface
        public void setLed(int r, int g, int b) {
            exec.submit(() -> doLed(r, g, b));
        }

        @JavascriptInterface
        public void rebootHeadset() {
            exec.submit(MainActivity.this::doReboot);
        }

        @JavascriptInterface
        public void checkUpdates() {
            exec.submit(MainActivity.this::checkForUpdates);
        }

        @JavascriptInterface
        public void downloadUpdate(String url, String version) {
            exec.submit(() -> doDownloadUpdate(url, version));
        }

        @JavascriptInterface
        public void openUrl(String url) {
            doOpenUrl(url);
        }

        @JavascriptInterface
        public String getBlocklists() {
            try {
                return readAssetText("blocklists.json");
            } catch (Exception e) {
                return "{\"categories\":[]}";
            }
        }

        @JavascriptInterface
        public void applyDomainBlock(String selectedIndices, String customDomains) {
            exec.submit(() -> MainActivity.this.applyDomainBlock(selectedIndices, customDomains));
        }

        @JavascriptInterface
        public void disableDomainBlock() {
            exec.submit(MainActivity.this::disableDomainBlock);
        }

        @JavascriptInterface
        public void checkDomainBlock() {
            exec.submit(MainActivity.this::checkDomainBlock);
        }

        @JavascriptInterface
        public void applyOtaBlock() {
            exec.submit(MainActivity.this::applyOtaBlock);
        }

        @JavascriptInterface
        public void restoreOtaBlock() {
            exec.submit(MainActivity.this::restoreOtaBlock);
        }

        @JavascriptInterface
        public void checkOtaBlock() {
            exec.submit(MainActivity.this::checkOtaBlock);
        }

        @JavascriptInterface
        public void log(String text) {
            emitLog(text);
        }
    }

    private void checkAdbStateQuiet() {
        if (adbConnected()) {
            emitStatus("adb", "connected", "Local ADB connected.", true);
            checkRootState();
        } else {
            emitStatus("adb", "disconnected", "Local ADB not connected.", false);
        }
    }
}
