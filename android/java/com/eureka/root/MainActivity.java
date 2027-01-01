package com.eureka.root;

import android.app.Activity;
import android.app.DownloadManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.database.Cursor;
import android.net.Uri;
import android.net.nsd.NsdManager;
import android.net.nsd.NsdServiceInfo;
import android.net.wifi.WifiManager;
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
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.HashMap;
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
    private static final Pattern PREF_VALUE = Pattern.compile(":\\s*([^\\]\\r\\n]+)");
    private static final Pattern ROOT_POLICY_ROW = Pattern.compile("uid=(\\d+)\\|policy=(\\d+)");
    private static final Pattern PACKAGE_NAME = Pattern.compile("[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)+");
    private static final String[] REMOTE_FILES = {
            "wq7x_run", "wq7x_kprobe", "cranberry_payload.sh", "session.sh",
            "singularity_magisk.sh", "guard.sh", "librootbeer_su.so",
            "HorizonX-Magisk.apk", "asuid", "submount", "fixdir", "rb_daemon", "rb_su"
    };
    private static final String ADB_CONNECT_SERVICE = "_adb-tls-connect._tcp.";
    private static final String ADB_PAIRING_SERVICE = "_adb-tls-pairing._tcp.";
    private static final String FRIDA_LATEST_API = "https://api.github.com/repos/frida/frida/releases/latest";
    private static final String FRIDA_XZ_REMOTE = "/data/local/tmp/eureka_frida_server.xz";
    private static final long PORT_DISCOVERY_TIMEOUT_MS = 180000L;
    private static final long PORT_AWAIT_MS = 10000L;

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
    private final Object portLock = new Object();
    private final ArrayDeque<PortResolveRequest> portResolveQueue = new ArrayDeque<>();
    private NsdManager nsdManager;
    private NsdManager.DiscoveryListener portConnectListener;
    private NsdManager.DiscoveryListener portPairingListener;
    private WifiManager.MulticastLock portMulticastLock;
    private final Runnable portDiscoveryTimeout = this::onPortDiscoveryTimeout;
    private volatile int portDiscoveryGen = 0;
    private volatile boolean portDiscoveryWanted = false;
    private volatile boolean portDiscoveryRunning = false;
    private volatile boolean portConnectStartFailed = false;
    private volatile boolean portPairingStartFailed = false;
    private volatile boolean portConnectRetried = false;
    private volatile boolean portPairingRetried = false;
    private volatile String portDiscoveryError = "";
    private String discoveredConnectPort = "";
    private String discoveredConnectHost = "";
    private String discoveredPairingPort = "";
    private String discoveredPairingHost = "";
    private boolean portResolving = false;

    private static final class PortResolveRequest {
        final NsdServiceInfo info;
        final boolean pairing;
        final int gen;

        PortResolveRequest(NsdServiceInfo info, boolean pairing, int gen) {
            this.info = info;
            this.pairing = pairing;
            this.gen = gen;
        }
    }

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
        nsdManager = (NsdManager) getSystemService(Context.NSD_SERVICE);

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
        if (portDiscoveryWanted && !portDiscoveryRunning) {
            ui.post(this::startPortDiscovery);
        }
        if (web != null) {
            ui.postDelayed(() -> {
                Profile p = profile();
                emit(deviceJson(p));
                final boolean zygiskPending = getSharedPreferences("eureka", MODE_PRIVATE)
                        .getBoolean("zygisk_restart_pending", false);
                exec.submit(() -> {
                    checkAdbStateQuiet();
                    if (zygiskPending && adbConnected() && rootAvailable()) {
                        try {
                            emitZygiskStatus(readZygiskStatus());
                        } catch (Exception e) {
                            emitLog("Zygisk status after restart: " + e.getMessage());
                        }
                    }
                });
            }, 800);
        }
    }

    @Override
    protected void onDestroy() {
        portDiscoveryWanted = false;
        stopPortDiscoveryInternal(true);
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

    // Keep the two root scripts that carry the runtime fixes in lockstep with
    // this APK. A cached payload download can otherwise keep running an older
    // guard/singularity after the app itself has been updated.
    private void overlayBundledRootPayload() {
        try {
            byte[] singularity = readAssetText("zygisk_magisk.sh").getBytes(StandardCharsets.UTF_8);
            try (OutputStream out = new FileOutputStream(new File(payloadDir, "singularity_magisk.sh"))) {
                out.write(singularity);
            }
            byte[] guard = readAssetText("root_guard.sh").getBytes(StandardCharsets.UTF_8);
            try (OutputStream out = new FileOutputStream(new File(payloadDir, "guard.sh"))) {
                out.write(guard);
            }
        } catch (Exception e) {
            emitLog("Bundled root guard/singularity overlay failed: " + e.getMessage());
        }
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
                overlayBundledRootPayload();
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
            overlayBundledRootPayload();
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

    private void emitAdbPorts(String state) {
        try {
            String cp, pp, ch, ph;
            synchronized (portLock) {
                cp = discoveredConnectPort;
                pp = discoveredPairingPort;
                ch = discoveredConnectHost;
                ph = discoveredPairingHost;
            }
            String text;
            if ("searching".equals(state)) {
                text = "Looking for this headset's ADB ports… Keep Wireless debugging on; for first-time pairing, keep the pairing dialog open.";
            } else if ("error".equals(state)) {
                text = "Port auto-detect failed: " + (portDiscoveryError.isEmpty() ? "unknown error" : portDiscoveryError)
                        + ". Enter the ports manually or try again.";
            } else if ("notfound".equals(state)) {
                text = "No ADB ports detected. Keep Wireless debugging on (and the pairing dialog open for first-time pairing), then tap Auto-detect ports.";
            } else if (!cp.isEmpty() && !pp.isEmpty()) {
                text = "Ports detected — pairing " + pp + ", connect " + cp + ". Enter the 6-digit pairing code, or use Connect only if already paired.";
            } else if (!cp.isEmpty()) {
                text = "Connect port detected (" + cp + "). Open Pair device with pairing code in Settings and keep it open to catch the pairing port.";
            } else if (!pp.isEmpty()) {
                text = "Pairing port detected (" + pp + "). Waiting for the connect port…";
            } else {
                text = "No ADB ports detected yet.";
            }
            JSONObject o = new JSONObject();
            o.put("type", "adbports");
            o.put("state", state);
            o.put("text", text);
            o.put("connectPort", cp);
            o.put("pairingPort", pp);
            o.put("connectHost", ch);
            o.put("pairingHost", ph);
            emit(o);
        } catch (Exception ignored) {
        }
    }

    private void startPortDiscovery() {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            ui.post(this::startPortDiscovery);
            return;
        }
        portDiscoveryWanted = true;
        stopPortDiscoveryInternal(false);
        final int gen;
        synchronized (portLock) {
            discoveredConnectPort = "";
            discoveredConnectHost = "";
            discoveredPairingPort = "";
            discoveredPairingHost = "";
            portResolveQueue.clear();
            portResolving = false;
            portDiscoveryError = "";
            portConnectStartFailed = false;
            portPairingStartFailed = false;
            portConnectRetried = false;
            portPairingRetried = false;
            gen = ++portDiscoveryGen;
            portLock.notifyAll();
        }
        portDiscoveryRunning = true;
        emitAdbPorts("searching");
        NsdManager nsd = nsdManager;
        if (nsd == null) {
            nsd = (NsdManager) getSystemService(Context.NSD_SERVICE);
            nsdManager = nsd;
        }
        if (nsd == null) {
            failPortDiscovery("Android NSD service unavailable");
            return;
        }
        acquirePortMulticastLock();
        portConnectListener = makePortDiscoveryListener(ADB_CONNECT_SERVICE, false, gen);
        portPairingListener = makePortDiscoveryListener(ADB_PAIRING_SERVICE, true, gen);
        try {
            nsd.discoverServices(ADB_CONNECT_SERVICE, NsdManager.PROTOCOL_DNS_SD, portConnectListener);
        } catch (Exception e) {
            portConnectStartFailed = true;
            emitLog("ADB connect-port discovery could not start: " + e.getMessage());
        }
        try {
            nsd.discoverServices(ADB_PAIRING_SERVICE, NsdManager.PROTOCOL_DNS_SD, portPairingListener);
        } catch (Exception e) {
            portPairingStartFailed = true;
            emitLog("ADB pairing-port discovery could not start: " + e.getMessage());
        }
        if (portConnectStartFailed && portPairingStartFailed) {
            failPortDiscovery("could not start mDNS discovery");
            return;
        }
        ui.removeCallbacks(portDiscoveryTimeout);
        ui.postDelayed(portDiscoveryTimeout, PORT_DISCOVERY_TIMEOUT_MS);
    }

    private NsdManager.DiscoveryListener makePortDiscoveryListener(final String serviceType, final boolean pairing, final int gen) {
        return new NsdManager.DiscoveryListener() {
            @Override
            public void onDiscoveryStarted(String regType) {
                emitLog("ADB " + (pairing ? "pairing" : "connect") + "-port discovery started.");
            }

            @Override
            public void onServiceFound(final NsdServiceInfo info) {
                ui.post(() -> {
                    if (gen != portDiscoveryGen || !portDiscoveryRunning) return;
                    enqueuePortResolve(info, pairing, gen);
                });
            }

            @Override
            public void onServiceLost(NsdServiceInfo info) {
            }

            @Override
            public void onStartDiscoveryFailed(String type, int errorCode) {
                ui.post(() -> onPortDiscoveryStartFailed(pairing, gen, errorCode));
            }

            @Override
            public void onStopDiscoveryFailed(String type, int errorCode) {
            }

            @Override
            public void onDiscoveryStopped(String type) {
            }
        };
    }

    private void onPortDiscoveryStartFailed(final boolean pairing, final int gen, final int errorCode) {
        if (gen != portDiscoveryGen || !portDiscoveryRunning) return;
        if (errorCode == NsdManager.FAILURE_ALREADY_ACTIVE) {
            final boolean firstRetry;
            if (pairing) {
                firstRetry = !portPairingRetried;
                portPairingRetried = true;
            } else {
                firstRetry = !portConnectRetried;
                portConnectRetried = true;
            }
            if (firstRetry) {
                ui.postDelayed(() -> retryPortDiscovery(pairing, gen), 450);
                return;
            }
        }
        if (pairing) portPairingStartFailed = true;
        else portConnectStartFailed = true;
        emitLog("ADB " + (pairing ? "pairing" : "connect") + "-port discovery failed (code " + errorCode + ").");
        if (portConnectStartFailed && portPairingStartFailed) {
            failPortDiscovery("mDNS discovery failed (code " + errorCode + ")");
        }
    }

    private void retryPortDiscovery(final boolean pairing, final int gen) {
        if (gen != portDiscoveryGen || !portDiscoveryRunning) return;
        NsdManager nsd = nsdManager;
        if (nsd == null) {
            onPortDiscoveryStartFailed(pairing, gen, NsdManager.FAILURE_INTERNAL_ERROR);
            return;
        }
        final String type = pairing ? ADB_PAIRING_SERVICE : ADB_CONNECT_SERVICE;
        NsdManager.DiscoveryListener listener = makePortDiscoveryListener(type, pairing, gen);
        if (pairing) portPairingListener = listener;
        else portConnectListener = listener;
        try {
            nsd.discoverServices(type, NsdManager.PROTOCOL_DNS_SD, listener);
        } catch (Exception e) {
            onPortDiscoveryStartFailed(pairing, gen, NsdManager.FAILURE_INTERNAL_ERROR);
        }
    }

    private void failPortDiscovery(String reason) {
        portDiscoveryError = reason == null ? "" : reason;
        stopPortDiscoveryInternal(false);
        emitAdbPorts("error");
    }

    private void onPortDiscoveryTimeout() {
        if (!portDiscoveryRunning) return;
        boolean any;
        synchronized (portLock) {
            any = !discoveredConnectPort.isEmpty() || !discoveredPairingPort.isEmpty();
        }
        stopPortDiscoveryInternal(false);
        emitAdbPorts(any ? "found" : "notfound");
    }

    private void stopPortDiscoveryInternal(boolean clearWanted) {
        if (clearWanted) portDiscoveryWanted = false;
        ui.removeCallbacks(portDiscoveryTimeout);
        portDiscoveryRunning = false;
        NsdManager nsd = nsdManager;
        NsdManager.DiscoveryListener cl = portConnectListener;
        NsdManager.DiscoveryListener pl = portPairingListener;
        portConnectListener = null;
        portPairingListener = null;
        if (nsd != null) {
            if (cl != null) {
                try { nsd.stopServiceDiscovery(cl); } catch (Exception ignored) {
                }
            }
            if (pl != null) {
                try { nsd.stopServiceDiscovery(pl); } catch (Exception ignored) {
                }
            }
        }
        releasePortMulticastLock();
        synchronized (portLock) {
            portResolveQueue.clear();
            portResolving = false;
            portDiscoveryGen++;
            portLock.notifyAll();
        }
    }

    private void acquirePortMulticastLock() {
        releasePortMulticastLock();
        try {
            WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            if (wm != null) {
                WifiManager.MulticastLock lock = wm.createMulticastLock("eureka-adb-port-discovery");
                lock.setReferenceCounted(false);
                lock.acquire();
                portMulticastLock = lock;
            }
        } catch (Exception e) {
            emitLog("mDNS multicast lock unavailable: " + e.getMessage());
        }
    }

    private void releasePortMulticastLock() {
        WifiManager.MulticastLock lock = portMulticastLock;
        portMulticastLock = null;
        if (lock != null) {
            try {
                if (lock.isHeld()) lock.release();
            } catch (Exception ignored) {
            }
        }
    }

    private void enqueuePortResolve(NsdServiceInfo info, boolean pairing, int gen) {
        synchronized (portLock) {
            if (gen != portDiscoveryGen || !portDiscoveryRunning) return;
            portResolveQueue.addLast(new PortResolveRequest(info, pairing, gen));
        }
        pumpPortResolveQueue(gen);
    }

    private void pumpPortResolveQueue(final int gen) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            ui.post(() -> pumpPortResolveQueue(gen));
            return;
        }
        final NsdManager nsd = nsdManager;
        if (nsd == null || gen != portDiscoveryGen || !portDiscoveryRunning) return;
        final PortResolveRequest req;
        synchronized (portLock) {
            if (portResolving || portResolveQueue.isEmpty()) return;
            req = portResolveQueue.removeFirst();
            portResolving = true;
        }
        try {
            nsd.resolveService(req.info, new NsdManager.ResolveListener() {
                @Override
                public void onResolveFailed(NsdServiceInfo serviceInfo, int errorCode) {
                    ui.post(() -> finishPortResolve(gen));
                }

                @Override
                public void onServiceResolved(final NsdServiceInfo resolved) {
                    final int port = resolved.getPort();
                    final String host = resolved.getHost() == null ? "" : resolved.getHost().getHostAddress();
                    if (port < 1 || port > 65535) {
                        ui.post(() -> finishPortResolve(gen));
                        return;
                    }
                    Thread t = new Thread(() -> {
                        final boolean open = isLocalPortOpen(port);
                        ui.post(() -> {
                            if (gen == portDiscoveryGen && portDiscoveryRunning && open) {
                                updateDiscoveredPort(req.pairing, port, host);
                            }
                            finishPortResolve(gen);
                        });
                    }, "eureka-adb-port-check");
                    t.setDaemon(true);
                    t.start();
                }
            });
        } catch (Exception e) {
            synchronized (portLock) {
                portResolving = false;
            }
            ui.post(() -> pumpPortResolveQueue(gen));
        }
    }

    private void finishPortResolve(int gen) {
        ui.post(() -> {
            if (gen != portDiscoveryGen) return;
            synchronized (portLock) {
                portResolving = false;
            }
            pumpPortResolveQueue(gen);
        });
    }

    private void updateDiscoveredPort(boolean pairing, int port, String host) {
        boolean changed;
        synchronized (portLock) {
            String value = String.valueOf(port);
            if (pairing) {
                changed = !value.equals(discoveredPairingPort);
                discoveredPairingPort = value;
                discoveredPairingHost = host == null ? "" : host;
            } else {
                changed = !value.equals(discoveredConnectPort);
                discoveredConnectPort = value;
                discoveredConnectHost = host == null ? "" : host;
            }
            portLock.notifyAll();
        }
        if (changed) {
            emitLog("Detected local ADB " + (pairing ? "pairing" : "connect") + " port " + port + ".");
        }
        emitAdbPorts("found");
    }

    private static boolean isLocalPortOpen(int port) {
        Socket s = new Socket();
        try {
            s.connect(new InetSocketAddress("127.0.0.1", port), 400);
            return true;
        } catch (Exception e) {
            return false;
        } finally {
            try { s.close(); } catch (Exception ignored) {
            }
        }
    }

    private String discoveredPort(boolean pairing) {
        synchronized (portLock) {
            return pairing ? discoveredPairingPort : discoveredConnectPort;
        }
    }

    private void ensurePortDiscovery() {
        if (portDiscoveryWanted && portDiscoveryRunning) return;
        portDiscoveryWanted = true;
        resetDiscoveredPorts();
        ui.post(this::startPortDiscovery);
    }

    private void resetDiscoveredPorts() {
        synchronized (portLock) {
            discoveredConnectPort = "";
            discoveredConnectHost = "";
            discoveredPairingPort = "";
            discoveredPairingHost = "";
            portDiscoveryError = "";
            portResolveQueue.clear();
            portResolving = false;
            portDiscoveryGen++;
            portLock.notifyAll();
        }
    }

    private void awaitPorts(boolean needPairing, boolean needConnect, long timeoutMs) {
        ensurePortDiscovery();
        long deadline = System.currentTimeMillis() + timeoutMs;
        synchronized (portLock) {
            while (true) {
                boolean pairingOk = !needPairing || !discoveredPairingPort.isEmpty();
                boolean connectOk = !needConnect || !discoveredConnectPort.isEmpty();
                if (pairingOk && connectOk) return;
                if (!portDiscoveryError.isEmpty()) return;
                long remaining = deadline - System.currentTimeMillis();
                if (remaining <= 0) return;
                try {
                    portLock.wait(Math.min(remaining, 500L));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
    }

    private static String portMissingMessage(boolean pairing) {
        if (pairing) {
            return "Pairing port not detected. Open Pair device with pairing code in Settings, keep it open, return here and tap Auto-detect ports — or enter the pairing port manually.";
        }
        return "Connect port not detected. Make sure Wireless debugging is on, then tap Auto-detect ports — or enter the connect port manually.";
    }

    private static final class ZygiskInfo {
        String state = "unavailable";
        String magisk = "";
        String bridge = "";
        boolean active = false;
        boolean armed = false;
        int modules = 0;
    }

    private ZygiskInfo readZygiskStatus() throws IOException {
        AdbResult r;
        String script = readAssetText("zygisk_status.sh");
        if (rootAvailable()) {
            r = runRootScript("eureka_zygisk_status.sh", script, 25000);
            if (!r.out.contains("__HX_ZYG_STATUS__=1")) {
                r = runShellScript("eureka_zygisk_status.sh", script, 25000);
            }
        } else {
            r = runShellScript("eureka_zygisk_status.sh", script, 25000);
        }
        if (!r.out.contains("__HX_ZYG_STATUS__=1")) {
            throw new IOException(r.out.trim());
        }
        ZygiskInfo info = new ZygiskInfo();
        for (String line : r.out.split("\\r?\\n")) {
            if (line.startsWith("STATE=")) info.state = line.substring(6).trim();
            else if (line.startsWith("MAGISK=")) info.magisk = line.substring(7).trim();
            else if (line.startsWith("BRIDGE=")) info.bridge = line.substring(7).trim();
            else if (line.startsWith("ACTIVE=")) info.active = "1".equals(line.substring(7).trim());
            else if (line.startsWith("MODULES=")) {
                try { info.modules = Integer.parseInt(line.substring(8).trim()); } catch (Exception ignored) {
                }
            }
        }
        info.active = info.active || "active".equals(info.state);
        info.armed = "armed".equals(info.state);
        return info;
    }

    private void emitZygiskStatus(ZygiskInfo info) {
        getSharedPreferences("eureka", MODE_PRIVATE).edit().putBoolean("zygisk_restart_pending", false).apply();
        String mod = info.modules > 0 ? " (" + info.modules + " Zygisk module" + (info.modules == 1 ? "" : "s") + " present)" : "";
        if (info.active) {
            emitTweak("zygisk", "active", "Zygisk is active in the running zygote" + mod + ". Tap Reload Zygisk modules after installing a Zygisk module.");
        } else if ("armed".equals(info.state)) {
            emitTweak("zygisk", "armed", "Zygisk is armed — Magisk has the loader injected and the native bridge is set. Restart the VR framework to apply it: tap Fix Zygisk.");
        } else if ("pending".equals(info.state)) {
            emitTweak("zygisk", "off", "Zygisk is enabled in Magisk, but the loader is not ready. Tap Fix Zygisk to reinitialize Magisk and reload.");
        } else if ("disabled".equals(info.state)) {
            emitTweak("zygisk", "off", "Zygisk is disabled. Tap Fix Zygisk to enable it and load the Zygisk loader.");
        } else if ("no_root".equals(info.state)) {
            emitTweak("zygisk", "error", "Root is required. Root the headset first.");
        } else {
            emitTweak("zygisk", "error", "Magisk is not running; root the headset first.");
        }
    }

    private void checkZygiskStatus() {
        if (!adbConnected()) {
            emitTweak("zygisk", "error", "ADB not connected.");
            return;
        }
        if (!rootAvailable()) {
            emitTweak("zygisk", "error", "Root is required. Root the headset first.");
            return;
        }
        try {
            emitZygiskStatus(readZygiskStatus());
        } catch (Exception e) {
            emitTweak("zygisk", "error", "Zygisk status error: " + e.getMessage());
        }
    }

    private void emitRootApps(String state, String text, JSONArray apps) {
        try {
            JSONObject o = new JSONObject();
            o.put("type", "rootapps");
            o.put("state", state);
            o.put("text", text == null ? "" : text);
            if (apps != null) o.put("apps", apps);
            emit(o);
        } catch (Exception ignored) {
        }
    }

    private static String rootAppsReason(String out) {
        String reason = "";
        for (String line : out.split("\\r?\\n")) {
            if (line.startsWith("REASON=")) reason = line.substring(7).trim();
        }
        switch (reason) {
            case "no_root":
                return "Root is required. Root the headset first.";
            case "magisk_missing":
                return "Magisk binary was not found for this boot. Root the headset first.";
            case "magiskd_down":
                return "magiskd is not running. Root the headset first.";
            case "magiskd_error":
                return "Could not query Magisk policies; magiskd is not responding.";
            case "policy_not_persisted":
                return "Magisk did not persist the policy write. Tap Fix Zygisk or re-root, then retry.";
            case "bad_uid":
            case "bad_policy":
            case "bad_operation":
                return "The policy request was malformed.";
            default:
                return reason.isEmpty() ? "Magisk did not accept the policy command." : "Magisk returned: " + reason;
        }
    }

    private static Map<Integer, Integer> parseRootPolicies(String out) {
        Map<Integer, Integer> policies = new HashMap<>();
        Matcher m = ROOT_POLICY_ROW.matcher(out);
        while (m.find()) {
            try {
                policies.put(Integer.parseInt(m.group(1)), Integer.parseInt(m.group(2)));
            } catch (Exception ignored) {
            }
        }
        return policies;
    }

    private JSONArray buildRootAppsJson(Map<Integer, Integer> policies) throws Exception {
        PackageManager pm = getPackageManager();
        List<ApplicationInfo> infos = pm.getInstalledApplications(0);
        List<JSONObject> rows = new ArrayList<>();
        String self = getPackageName();
        for (ApplicationInfo ai : infos) {
            if ((ai.flags & ApplicationInfo.FLAG_SYSTEM) != 0) continue;
            if (self.equals(ai.packageName)) continue;
            if ("com.horizonx.magisk".equals(ai.packageName)) continue;
            JSONObject o = new JSONObject();
            o.put("uid", ai.uid);
            o.put("label", String.valueOf(pm.getApplicationLabel(ai)));
            o.put("pkg", ai.packageName == null ? "" : ai.packageName);
            Integer policy = policies.get(ai.uid);
            o.put("policy", policy == null ? 0 : policy);
            rows.add(o);
        }
        rows.sort((a, b) -> {
            int c = a.optString("label").toLowerCase(Locale.ROOT)
                    .compareTo(b.optString("label").toLowerCase(Locale.ROOT));
            if (c != 0) return c;
            return a.optString("pkg").compareTo(b.optString("pkg"));
        });
        JSONArray arr = new JSONArray();
        for (JSONObject row : rows) arr.put(row);
        return arr;
    }

    private void doCheckRootApps() {
        doCheckRootApps("");
    }

    private void doCheckRootApps(String note) {
        if (!adbConnected()) {
            emitRootApps("error", "ADB not connected. Connect first.", null);
            return;
        }
        if (!rootAvailable()) {
            emitRootApps("error", "Root is required. Root the headset first.", null);
            return;
        }
        emitRootApps("working", "Loading installed apps and Magisk policies...", null);
        try {
            AdbResult r = runRootScript("eureka_root_apps.sh", readAssetText("root_apps.sh"), 30000, "list");
            if (!r.out.contains("__HX_ROOT_APPS__=list_ok")) {
                emitRootApps("error", "Could not read Magisk policies: " + rootAppsReason(r.out), null);
                return;
            }
            JSONArray apps = buildRootAppsJson(parseRootPolicies(r.out));
            int allowed = 0;
            for (int i = 0; i < apps.length(); i++) {
                JSONObject o = apps.optJSONObject(i);
                if (o != null && o.optInt("policy", 0) == 2) allowed++;
            }
            String text = (note == null || note.isEmpty() ? "" : note + " ")
                    + "Loaded " + apps.length() + " apps — " + allowed + " allowed.";
            emitRootApps("loaded", text, apps);
        } catch (Exception e) {
            emitRootApps("error", "Root apps error: " + e.getMessage(), null);
        }
    }

    private void doSetRootAppPolicy(int uid, int policy, String pkg) {
        if (policy != 1 && policy != 2) {
            emitRootApps("error", "Invalid superuser policy.", null);
            return;
        }
        if (!adbConnected()) {
            emitRootApps("error", "ADB not connected. Connect first.", null);
            return;
        }
        if (!rootAvailable()) {
            emitRootApps("error", "Root is required. Root the headset first.", null);
            return;
        }
        emitRootApps("working", "Writing superuser policy for UID " + uid + "...", null);
        try {
            AdbResult r = runRootScript("eureka_root_apps.sh", readAssetText("root_apps.sh"), 30000, "set " + uid + " " + policy);
            for (String line : r.out.split("\\r?\\n")) {
                if (!line.trim().isEmpty()) emitLog(line);
            }
            if (r.out.contains("__HX_ROOT_APPS__=set_ok")) {
                boolean restart = pkg != null && PACKAGE_NAME.matcher(pkg).matches();
                if (restart) {
                    AdbResult stop = adb(15000, "shell", "am force-stop " + pkg);
                    emitLog("$ am force-stop " + pkg + "\n" + stop.out.trim());
                }
                doCheckRootApps((policy == 2 ? "Superuser allowed" : "Superuser denied") + " for UID " + uid
                        + (restart ? ". " + pkg + " was stopped so it restarts with the new policy." : "."));
            } else {
                emitRootApps("error", "Superuser change was NOT applied: " + rootAppsReason(r.out), null);
            }
        } catch (Exception e) {
            emitRootApps("error", "Root apps error: " + e.getMessage(), null);
        }
    }

    private boolean ensureRemotePayloadFile(String localName, String remote) throws IOException {
        // Always push the staged file: a copy left in /data/local/tmp by an
        // earlier root session can be older than the app's bundled guard.
        File f = new File(payloadDir, localName);
        if (!f.isFile() || f.length() <= 0) {
            Profile p = profile();
            if (!payloadReady(p) && !ensurePayload(p, false)) return false;
        }
        if (!f.isFile() || f.length() <= 0) return false;
        AdbResult push = adb(60000, "push", f.getAbsolutePath(), remote);
        emitLog("$ adb push " + localName + " " + remote + "\n" + push.out.trim());
        return push.code == 0 && !push.out.toLowerCase(Locale.ROOT).contains("error");
    }

    private boolean pushBundledZygiskMagisk() throws IOException {
        String script = readAssetText("zygisk_magisk.sh");
        File local = stageLocalScript("eureka_zygisk_magisk.sh", script);
        AdbResult p = adb(20000, "push", local.getAbsolutePath(), "/data/local/tmp/eureka_zygisk_magisk.sh");
        emitLog("$ adb push eureka_zygisk_magisk.sh /data/local/tmp/eureka_zygisk_magisk.sh\n" + p.out.trim());
        return p.code == 0;
    }

    private void restartZygoteForZygisk() {
        try {
            getSharedPreferences("eureka", MODE_PRIVATE).edit().putBoolean("zygisk_restart_pending", true).commit();
            emitLog("Queueing a detached zygote reload (8s delay) to load Zygisk. EureKA.root closes when the VR framework restarts.");
            emitTweak("zygisk", "working", "Zygisk is ready. The VR framework will restart in about 8 seconds and return in about a minute — the screen may show the boot animation and go black while it reloads. Keep the headset awake; root stays active.");
            // Queue the reload detached from this app/ADB session. The immediate
            // setprop path could outrun the restarted guard and leave a new zygote
            // without its /debug_ramdisk bridge (black screen). A delayed, detached
            // reload mirrors HorizonX's tested Zygisk activation sequence.
            String cmd = "su -c 'setsid sh -c \"sleep 8; setprop ctl.restart zygote; "
                    + "echo rc=\\$? > /data/local/tmp/eureka_zygote_reload.log\" "
                    + ">/dev/null 2>&1 </dev/null & echo __EUREKA_ZYGOTE_RELOAD__' 2>&1";
            AdbResult r = adb(20000, "shell", cmd);
            emitLog(r.out.trim());
            if (!r.out.contains("__EUREKA_ZYGOTE_RELOAD__")) {
                getSharedPreferences("eureka", MODE_PRIVATE).edit().putBoolean("zygisk_restart_pending", false).apply();
                emitLog("Could not queue the zygote reload; root remains active. Reboot and root again, or retry Fix Zygisk.");
                emitTweak("zygisk", "error", "Could not queue the VR framework reload. Retry Fix Zygisk; if it keeps failing, reboot and root again.");
            }
        } catch (Exception e) {
            emitLog("Zygote restart request ended: " + e);
        }
    }

    private void doFixZygisk() {
        if (!adbConnected()) {
            emitTweak("zygisk", "error", "ADB not connected.");
            return;
        }
        if (!rootAvailable()) {
            emitTweak("zygisk", "error", "Root is required. Root the headset first.");
            return;
        }
        try {
            overlayBundledRootPayload();
            emitTweak("zygisk", "working", "Checking Zygisk state...");
            ZygiskInfo before = readZygiskStatus();
            // Always run the full fix/reload path, even when Zygisk is already active.
            // A newly installed Zygisk module (Vector, etc.) needs Magisk's service stage
            // rerun so its service.sh can start the module's daemon.
            boolean reloadModules = before.active || before.armed;
            if (reloadModules) {
                emitTweak("zygisk", "working", "Reloading Zygisk and module services...");
            }
            emitTweak("zygisk", "working", "Preparing the Zygisk payload...");
            if (!pushBundledZygiskMagisk()) {
                emitTweak("zygisk", "error", "Could not stage the Zygisk payload on the headset.");
                return;
            }
            if (!ensureRemotePayloadFile("HorizonX-Magisk.apk", "/data/local/tmp/HorizonX-Magisk.apk")
                    || !ensureRemotePayloadFile("guard.sh", "/data/local/tmp/guard.sh")
                    || !ensureRemotePayloadFile("librootbeer_su.so", "/data/local/tmp/librootbeer_su.so")) {
                emitTweak("zygisk", "error", "Could not stage the Magisk payload files. Re-root the headset and retry.");
                return;
            }
            emitTweak("zygisk", "working", reloadModules
                    ? "Reloading Zygisk modules and reinitializing Magisk. This can take a minute..."
                    : "Enabling Zygisk and reinitializing Magisk. This can take a minute...");
            AdbResult r = runRootScript("eureka_zygisk_fix.sh", readAssetText("zygisk_fix.sh"), 240000);
            for (String line : r.out.split("\\r?\\n")) emitLog(line);
            emitTweak("zygisk", "working", "Verifying Zygisk state...");
            ZygiskInfo after = readZygiskStatus();
            if (after.active || after.armed) {
                // Even an "active" reading can come from the old zygote that still maps
                // libzygisk.so. Restart it so the refreshed module set is loaded.
                emitTweak("zygisk", "working", reloadModules
                        ? "Zygisk modules reloaded. Restarting the VR framework..."
                        : "Zygisk enabled. Restarting the VR framework...");
                restartZygoteForZygisk();
                return;
            }
            emitTweak("zygisk", "error", "Zygisk fix did not complete (state: " + after.state + "). Check the console, then re-root or reboot and retry.");
        } catch (Exception e) {
            emitTweak("zygisk", "error", "Zygisk fix error: " + e.getMessage());
        }
    }

    private static final class FridaRelease {
        String tag = "";
        String version = "";
        String assetName = "";
        String url = "";
        String digest = "";
        long size = 0;
    }

    private static final class FridaInfo {
        boolean installed = false;
        boolean running = false;
        boolean listening = false;
        String version = "";
        String pid = "";
    }

    private FridaInfo readFridaStatus() throws IOException {
        String script = readAssetText("frida_status.sh");
        AdbResult r = runRootScript("eureka_frida_status.sh", script, 25000);
        if (!r.out.contains("__HX_FRIDA_STATUS__=1")) {
            r = runShellScript("eureka_frida_status.sh", script, 25000);
        }
        if (!r.out.contains("__HX_FRIDA_STATUS__=1")) {
            throw new IOException(r.out.trim());
        }
        FridaInfo info = new FridaInfo();
        for (String line : r.out.split("\\r?\\n")) {
            if (line.startsWith("INSTALLED=")) info.installed = "1".equals(line.substring(10).trim());
            else if (line.startsWith("VERSION=")) info.version = line.substring(8).trim();
            else if (line.startsWith("RUNNING=")) info.running = "1".equals(line.substring(8).trim());
            else if (line.startsWith("PID=")) info.pid = line.substring(4).trim();
            else if (line.startsWith("LISTEN=")) info.listening = "1".equals(line.substring(7).trim());
        }
        return info;
    }

    private void emitFridaStatus(FridaInfo info) {
        String v = info.version.isEmpty() ? "" : " " + info.version;
        if (info.running) {
            String pid = info.pid.isEmpty() ? "" : " (PID " + info.pid + ")";
            if (info.listening) {
                emitTweak("frida", "running", "Frida Server" + v + " is running on 127.0.0.1:27042" + pid + ".");
            } else {
                emitTweak("frida", "running", "Frida Server" + v + " is running" + pid + ", but port 27042 is not listening yet.");
            }
        } else if (info.installed) {
            emitTweak("frida", "stopped", "Frida Server" + v + " is installed but not running. Tap Install latest + start.");
        } else {
            emitTweak("frida", "off", "Frida Server is not installed. Tap Install latest + start.");
        }
    }

    private void checkFridaStatus() {
        if (!adbConnected()) {
            emitTweak("frida", "error", "ADB not connected.");
            return;
        }
        if (!rootAvailable()) {
            emitTweak("frida", "error", "Root is required. Root the headset first.");
            return;
        }
        try {
            emitFridaStatus(readFridaStatus());
        } catch (Exception e) {
            emitTweak("frida", "error", "Frida status error: " + e.getMessage());
        }
    }

    private FridaRelease fetchLatestFridaRelease() throws IOException {
        HttpURLConnection conn = null;
        try {
            URL url = new URL(FRIDA_LATEST_API);
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(15000);
            conn.setReadTimeout(25000);
            conn.setInstanceFollowRedirects(true);
            conn.setRequestProperty("User-Agent", "EureKa.root-Android/" + currentVersion());
            conn.setRequestProperty("Accept", "application/vnd.github+json");
            int code = conn.getResponseCode();
            InputStream stream = code >= 200 && code < 300 ? conn.getInputStream() : conn.getErrorStream();
            StringBuilder sb = new StringBuilder();
            if (stream != null) {
                try (BufferedReader br = new BufferedReader(new InputStreamReader(stream, StandardCharsets.UTF_8))) {
                    String line;
                    while ((line = br.readLine()) != null) sb.append(line).append('\n');
                }
            }
            if (code != 200) throw new IOException("GitHub HTTP " + code);
            JSONObject j = new JSONObject(sb.toString());
            String tag = j.optString("tag_name", "").trim();
            JSONArray assets = j.optJSONArray("assets");
            JSONObject chosen = null;
            if (assets != null) {
                for (int i = 0; i < assets.length(); i++) {
                    JSONObject a = assets.getJSONObject(i);
                    String name = a.optString("name", "");
                    if (name.startsWith("frida-server-") && name.endsWith("-android-arm64.xz")) {
                        chosen = a;
                        break;
                    }
                }
            }
            if (tag.isEmpty()) throw new IOException("GitHub returned a release without a tag");
            if (chosen == null) throw new IOException("No android-arm64 frida-server asset in " + tag);
            FridaRelease rel = new FridaRelease();
            rel.tag = tag;
            rel.version = tag.replaceFirst("^[vV]", "");
            rel.assetName = chosen.optString("name", "");
            rel.url = chosen.optString("browser_download_url", "");
            rel.digest = chosen.optString("digest", "");
            rel.size = chosen.optLong("size", 0L);
            if (rel.url.isEmpty()) throw new IOException("frida-server asset has no download URL");
            return rel;
        } catch (Exception e) {
            if (e instanceof IOException) throw (IOException) e;
            throw new IOException("latest Frida release lookup failed: " + e.getMessage());
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static String toHex(byte[] data) {
        StringBuilder sb = new StringBuilder(data.length * 2);
        for (byte b : data) sb.append(String.format(Locale.ROOT, "%02x", b & 0xff));
        return sb.toString();
    }

    private static String sha256Hex(File file) throws IOException {
        MessageDigest md;
        try {
            md = MessageDigest.getInstance("SHA-256");
        } catch (Exception e) {
            throw new IOException("SHA-256 unavailable");
        }
        try (InputStream in = new FileInputStream(file)) {
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
        }
        return toHex(md.digest());
    }

    private File downloadFridaAsset(FridaRelease rel) throws IOException {
        File dir = new File(getCacheDir(), "frida");
        if (!dir.exists() && !dir.mkdirs()) throw new IOException("cannot create Frida cache dir");
        File dest = new File(dir, rel.assetName);
        File part = new File(dest.getAbsolutePath() + ".part");
        String expected = rel.digest == null ? "" : rel.digest.trim().toLowerCase(Locale.ROOT);
        if (expected.startsWith("sha256:")) expected = expected.substring(7).trim();
        if (!expected.matches("[0-9a-f]{64}")) expected = "";
        if (dest.isFile() && dest.length() > 0 && (rel.size <= 0 || dest.length() == rel.size)) {
            if (expected.isEmpty() || expected.equals(sha256Hex(dest))) {
                emitLog("Using cached " + rel.assetName + " (" + dest.length() + " bytes).");
                return dest;
            }
        }
        if (part.exists()) part.delete();
        HttpURLConnection conn = null;
        try {
            URL url = new URL(rel.url);
            conn = (HttpURLConnection) url.openConnection();
            conn.setConnectTimeout(20000);
            conn.setReadTimeout(120000);
            conn.setInstanceFollowRedirects(true);
            conn.setRequestProperty("User-Agent", "EureKa.root-Android/" + currentVersion());
            int code = conn.getResponseCode();
            if (code != 200) throw new IOException("download HTTP " + code);
            long total = conn.getContentLengthLong();
            if (total <= 0) total = rel.size;
            MessageDigest md;
            try {
                md = MessageDigest.getInstance("SHA-256");
            } catch (Exception e) {
                throw new IOException("SHA-256 unavailable");
            }
            long done = 0;
            int lastBucket = -1;
            byte[] buf = new byte[65536];
            try (InputStream in = conn.getInputStream(); OutputStream out = new FileOutputStream(part)) {
                int n;
                while ((n = in.read(buf)) > 0) {
                    out.write(buf, 0, n);
                    md.update(buf, 0, n);
                    done += n;
                    if (total > 0) {
                        int pct = (int) Math.min(99L, (done * 100L) / total);
                        int bucket = pct / 10;
                        if (bucket > lastBucket) {
                            lastBucket = bucket;
                            emitTweak("frida", "working", "Downloading frida-server " + rel.version + "... " + pct + "%");
                        }
                    }
                }
            }
            if (done <= 0) throw new IOException("empty download");
            String got = toHex(md.digest());
            if (!expected.isEmpty() && !expected.equals(got)) throw new IOException("SHA-256 mismatch");
            if (dest.exists() && !dest.delete()) throw new IOException("cannot replace cached download");
            if (!part.renameTo(dest)) throw new IOException("could not save frida-server download");
            emitLog("Downloaded " + rel.assetName + " (" + dest.length() + " bytes, sha256 " + got + ").");
            return dest;
        } catch (Exception e) {
            if (e instanceof IOException) throw (IOException) e;
            throw new IOException("Frida download failed: " + e.getMessage());
        } finally {
            if (conn != null) conn.disconnect();
            if (part.exists()) part.delete();
        }
    }

    private AdbResult runFridaInstallScript(FridaRelease rel) throws IOException {
        String safeVersion = rel.version.replaceAll("[^0-9A-Za-z._-]", "_");
        if (safeVersion.isEmpty()) safeVersion = "latest";
        String script = readAssetText("frida_install_start.sh").replace("__FRIDA_VERSION__", safeVersion);
        return runRootScript("eureka_frida_install.sh", script, 240000);
    }

    private void doInstallFrida() {
        if (!adbConnected()) {
            emitTweak("frida", "error", "ADB not connected.");
            return;
        }
        if (!rootAvailable()) {
            emitTweak("frida", "error", "Root is required. Root the headset first.");
            return;
        }
        try {
            emitTweak("frida", "working", "Checking for the latest frida-server release...");
            FridaRelease rel = fetchLatestFridaRelease();
            emitLog("Latest Frida release: " + rel.tag + " (" + rel.assetName + ", " + rel.size + " bytes).");
            FridaInfo before = null;
            try {
                before = readFridaStatus();
            } catch (Exception e) {
                emitLog("Frida status before install: " + e.getMessage());
            }
            boolean latestInstalled = before != null && before.installed
                    && !before.version.isEmpty() && rel.version.equals(before.version);
            if (latestInstalled && before.running) {
                emitFridaStatus(before);
                return;
            }
            adb(8000, "shell", "rm -f " + FRIDA_XZ_REMOTE);
            if (!latestInstalled) {
                emitTweak("frida", "working", "Downloading frida-server " + rel.version + "...");
                File asset = downloadFridaAsset(rel);
                emitTweak("frida", "working", "Pushing frida-server " + rel.version + " to the headset...");
                AdbResult push = adb(120000, "push", asset.getAbsolutePath(), FRIDA_XZ_REMOTE);
                emitLog("$ adb push " + asset.getName() + " " + FRIDA_XZ_REMOTE + "\n" + push.out.trim());
                if (push.code != 0 || push.out.toLowerCase(Locale.ROOT).contains("error")) {
                    emitTweak("frida", "error", "Could not push frida-server to the headset.");
                    return;
                }
            }
            emitTweak("frida", "working", latestInstalled
                    ? "Starting Frida Server " + rel.version + "..."
                    : "Installing and starting Frida Server " + rel.version + "...");
            AdbResult r = runFridaInstallScript(rel);
            for (String line : r.out.split("\\r?\\n")) emitLog(line);
            FridaInfo after = null;
            try {
                after = readFridaStatus();
            } catch (Exception e) {
                emitLog("Frida status after start: " + e.getMessage());
            }
            if (after != null && after.running) {
                emitFridaStatus(after);
                return;
            }
            adb(8000, "shell", "rm -f " + FRIDA_XZ_REMOTE);
            String state = after == null ? "unknown" : (after.installed ? "installed but not running" : "not installed");
            emitTweak("frida", "error", "Frida Server did not start (" + state + "). Check the console log.");
        } catch (Exception e) {
            emitTweak("frida", "error", "Frida install error: " + e.getMessage());
            emitLog("Frida install error: " + e);
            try {
                adb(8000, "shell", "rm -f " + FRIDA_XZ_REMOTE);
            } catch (Exception ignored) {
            }
        }
    }

    private void doStopFrida() {
        if (!adbConnected()) {
            emitTweak("frida", "error", "ADB not connected.");
            return;
        }
        if (!rootAvailable()) {
            emitTweak("frida", "error", "Root is required. Root the headset first.");
            return;
        }
        try {
            emitTweak("frida", "working", "Stopping Frida Server...");
            AdbResult r = runRootScript("eureka_frida_stop.sh", readAssetText("frida_stop.sh"), 30000);
            for (String line : r.out.split("\\r?\\n")) emitLog(line);
            FridaInfo after = readFridaStatus();
            if (after.running) {
                emitTweak("frida", "error", "Frida Server is still running"
                        + (after.pid.isEmpty() ? "." : " (PID " + after.pid + ")."));
            } else {
                emitFridaStatus(after);
            }
        } catch (Exception e) {
            emitTweak("frida", "error", "Frida stop error: " + e.getMessage());
        }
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
        String pp = pairPort == null ? "" : pairPort.trim();
        String cc = connectPort == null ? "" : connectPort.trim();
        String pc = code == null ? "" : code.trim();
        if (pc.isEmpty()) {
            emitStatus("adb", "error", "Enter the 6-digit pairing code.", false);
            return;
        }
        emitStatus("adb", "pairing", "Starting local ADB server...", false);
        AdbResult srv = adb(15000, "start-server");
        emitLog(srv.out.trim());
        if (pp.isEmpty() || cc.isEmpty()) {
            String waitText;
            if (pp.isEmpty() && cc.isEmpty()) waitText = "Detecting ADB pairing and connect ports...";
            else if (pp.isEmpty()) waitText = "Detecting ADB pairing port...";
            else waitText = "Detecting ADB connect port...";
            emitStatus("adb", "pairing", waitText, false);
            awaitPorts(pp.isEmpty(), cc.isEmpty(), PORT_AWAIT_MS);
            if (pp.isEmpty()) pp = discoveredPort(true);
            if (cc.isEmpty()) cc = discoveredPort(false);
            if (pp.isEmpty()) {
                emitStatus("adb", "error", portMissingMessage(true), false);
                return;
            }
            if (cc.isEmpty()) {
                emitStatus("adb", "error", portMissingMessage(false), false);
                return;
            }
            emitLog("Using auto-detected ADB ports: pairing=" + pp + ", connect=" + cc);
        }
        emitStatus("adb", "pairing", "Pairing with 127.0.0.1:" + pp + "...", false);
        AdbResult pr = adb(30000, "pair", "127.0.0.1:" + pp, pc);
        emitLog("$ adb pair 127.0.0.1:" + pp + " <code>\n" + pr.out.trim());
        doConnect(cc);
    }

    private void doConnect(String connectPort) {
        String cp = connectPort == null ? "" : connectPort.trim();
        if (cp.isEmpty()) {
            emitStatus("adb", "pairing", "Detecting ADB connect port...", false);
            awaitPorts(false, true, PORT_AWAIT_MS);
            cp = discoveredPort(false);
            if (cp.isEmpty()) {
                emitStatus("adb", "error", portMissingMessage(false), false);
                return;
            }
            emitLog("Using auto-detected connect port: " + cp);
        }
        emitStatus("adb", "pairing", "Connecting to 127.0.0.1:" + cp + "...", false);
        AdbResult cr = adb(30000, "connect", "127.0.0.1:" + cp);
        emitLog("$ adb connect 127.0.0.1:" + cp + "\n" + cr.out.trim());
        AdbResult dev = adb(12000, "devices");
        emitLog(dev.out.trim());
        if (adbConnected()) {
            emitStatus("adb", "connected", "Connected to headset ADB on 127.0.0.1:" + cp, true);
            portDiscoveryWanted = false;
            ui.post(() -> stopPortDiscoveryInternal(false));
            checkRootState();
            if (getSharedPreferences("eureka", MODE_PRIVATE).getBoolean("zygisk_restart_pending", false)) {
                try {
                    emitZygiskStatus(readZygiskStatus());
                } catch (Exception e) {
                    emitLog("Zygisk status after reconnect: " + e.getMessage());
                }
            }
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
        overlayBundledRootPayload();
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
            if (code == 0) {
                emitStatus("root", "ok", "Root chain finished. Verifying...", true);
                AdbResult zr = adb(12000, "shell",
                        "grep -h '^sl_magisk_zygisk=' /data/local/tmp/rootbeer_result /data/local/tmp/rootbeer_payload_result 2>/dev/null | tail -n 1");
                if (zr.out.contains("sl_magisk_zygisk=armed")) {
                    emitLog("Zygisk is enabled and armed; restarting the VR framework once to load it (root stays active).");
                    emitStatus("root", "ok", "Root complete. Zygisk armed; restarting the VR framework once...", true);
                    restartZygoteForZygisk();
                    return;
                }
            } else {
                emitStatus("root", "error", "Root chain ended with code " + code + ". See console.", false);
            }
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
        return runScript(name, script, asRoot, timeoutMs, "");
    }

    private AdbResult runScript(String name, String script, boolean asRoot, long timeoutMs, String args) throws IOException {
        File f = stageLocalScript(name, script);
        String remote = "/data/local/tmp/" + name;
        AdbResult p = adb(20000, "push", f.getAbsolutePath(), remote);
        if (p.code != 0) throw new IOException("adb push failed for " + name);
        String argPart = (args == null || args.isEmpty()) ? "" : " " + args;
        AdbResult r;
        if (asRoot) {
            r = adb(timeoutMs, "shell", "su -c 'sh " + remote + argPart + "'");
            if (!r.out.contains("__HX_")) {
                AdbResult r2 = adb(timeoutMs, "shell", "au -c 'sh " + remote + argPart + "'");
                if (r2.out.contains("__HX_")) r = r2;
            }
        } else {
            r = adb(timeoutMs, "shell", "sh " + remote + argPart);
        }
        adb(8000, "shell", "rm -f " + remote);
        return r;
    }

    private AdbResult runRootScript(String name, String script, long timeoutMs) throws IOException {
        return runScript(name, script, true, timeoutMs);
    }

    private AdbResult runRootScript(String name, String script, long timeoutMs, String args) throws IOException {
        return runScript(name, script, true, timeoutMs, args);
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
            String upi = "0", upd = "0", uprot = "0", upxml = "0", nuxi = "0", nuxd = "0", guard = "0", root = "0", uec = "0";
            String url = "", dl = "", otaoff = "", defer = "", app = "", shut = "";
            for (String line : r.out.split("\\r?\\n")) {
                if (line.startsWith("UPI=")) upi = line.substring(4).trim();
                else if (line.startsWith("UPD=")) upd = line.substring(4).trim();
                else if (line.startsWith("UPROT=")) uprot = line.substring(6).trim();
                else if (line.startsWith("UPXML=")) upxml = line.substring(6).trim();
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
            boolean upProtected = "1".equals(uprot) && !upDisabled;
            boolean upXmlQueued = "1".equals(upxml) && upInstalled && !upDisabled;
            boolean nuxInstalled = "1".equals(nuxi);
            boolean nuxDisabled = "1".equals(nuxd);
            boolean upOk = !upInstalled || upDisabled || upProtected || upXmlQueued;
            boolean nuxOk = !nuxInstalled || nuxDisabled;
            boolean guardOn = "1".equals(guard);
            boolean uecOk = "1".equals(uec);
            boolean urlAny = url.contains("127.0.0.1") || dl.contains("127.0.0.1");
            boolean urlBlocked = url.contains("127.0.0.1") && dl.contains("127.0.0.1");
            boolean autoBlocked = "1".equals(otaoff);
            boolean prefsBlocked = prefDeferBlocked(defer) && prefFalse(app) && prefFalse(shut);
            boolean prefsTouched = prefDeferBlocked(defer) || prefFalse(app) || prefFalse(shut);
            boolean full = urlBlocked && autoBlocked && upOk && nuxOk && (!rootOn || prefsBlocked);
            boolean any = urlAny || autoBlocked || (rootOn && prefsTouched) || guardOn
                    || (upInstalled && (upDisabled || upProtected || upXmlQueued)) || (nuxInstalled && nuxDisabled);
            String state = full ? "on" : (any ? "partial" : "off");
            StringBuilder summary = new StringBuilder();
            summary.append("URLs: ").append(urlBlocked ? "127.0.0.1" : (urlAny ? "partly redirected" : "stock"));
            summary.append(" | auto-OTA: ").append(autoBlocked ? "off" : "stock");
            summary.append(" | prefs: ");
            if (rootOn && prefsBlocked) summary.append("defer/app/shutdown off");
            else if (rootOn) {
                summary.append("defer=").append(prefValue(defer).isEmpty() ? "?" : prefValue(defer));
                summary.append(", app=").append(prefValue(app).isEmpty() ? "?" : prefValue(app));
                summary.append(", shutdown=").append(prefValue(shut).isEmpty() ? "?" : prefValue(shut));
            }
            else summary.append("unreadable (root offline)");
            summary.append(" | updater pkg: ").append(pkgState(upInstalled, upDisabled, upProtected, upXmlQueued));
            summary.append(" | NUX pkg: ").append(pkgState(nuxInstalled, nuxDisabled, false, false));
            summary.append(" | live guard: ").append(guardOn ? "running" : "off");
            if (!guardOn && !uecOk) summary.append(" (update_engine_client unavailable)");
            String text;
            if (full) text = "OTA Update Blocker active. " + summary;
            else if (any) text = "OTA Update Blocker partial. " + summary;
            else text = "OTA Update Blocker off. " + summary;
            if (full && !guardOn && uecOk) text += " Live guard not running; reapply Block updates to rearm it.";
            else if (!full && any) text += " Reapply Block updates to restore the missing layers.";
            if (full && upXmlQueued) text += " Updater package disable is queued in package-restrictions for the next boot; current layers already block updates.";
            emitTweak("ota", state, text);
        } catch (Exception e) {
            emitTweak("ota", "error", "OTA status error: " + e.getMessage());
        }
    }

    private static String pkgState(boolean installed, boolean disabled, boolean protectedPkg, boolean queued) {
        if (!installed) return "not installed";
        if (disabled) return "disabled";
        if (queued) return "protected — XML disable queued for reboot";
        if (protectedPkg) return "platform-protected (other layers active)";
        return "ENABLED";
    }

    private static String prefValue(String s) {
        if (s == null) return "";
        Matcher m = PREF_VALUE.matcher(s);
        if (m.find()) return m.group(1).trim();
        return s.trim();
    }

    private static long prefLong(String s) {
        Matcher m = INTEGER.matcher(prefValue(s));
        if (!m.find()) return Long.MIN_VALUE;
        try {
            return Long.parseLong(m.group());
        } catch (Exception e) {
            return Long.MIN_VALUE;
        }
    }

    private static boolean prefFalse(String s) {
        String v = prefValue(s).toLowerCase(Locale.ROOT);
        if ("false".equals(v) || "off".equals(v) || "0".equals(v)) return true;
        return prefLong(s) == 0L;
    }

    private static boolean prefDeferBlocked(String s) {
        return prefLong(s) >= 999999999999L;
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
        public void discoverPorts() {
            portDiscoveryWanted = true;
            resetDiscoveredPorts();
            ui.post(MainActivity.this::startPortDiscovery);
        }

        @JavascriptInterface
        public void stopPortDiscovery() {
            ui.post(() -> stopPortDiscoveryInternal(true));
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
        public void fixZygisk() {
            exec.submit(MainActivity.this::doFixZygisk);
        }

        @JavascriptInterface
        public void checkZygisk() {
            exec.submit(MainActivity.this::checkZygiskStatus);
        }

        @JavascriptInterface
        public void checkRootApps() {
            exec.submit(() -> doCheckRootApps());
        }

        @JavascriptInterface
        public void setRootAppPolicy(int uid, int policy, String pkg) {
            exec.submit(() -> doSetRootAppPolicy(uid, policy, pkg));
        }

        @JavascriptInterface
        public void installFrida() {
            exec.submit(MainActivity.this::doInstallFrida);
        }

        @JavascriptInterface
        public void stopFrida() {
            exec.submit(MainActivity.this::doStopFrida);
        }

        @JavascriptInterface
        public void checkFrida() {
            exec.submit(MainActivity.this::checkFridaStatus);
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
