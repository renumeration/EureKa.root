$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$sdk = Join-Path $env:LOCALAPPDATA 'Android\Sdk'
$bt = Join-Path $sdk 'build-tools\36.0.0'
$androidJar = Join-Path $sdk 'platforms\android-34\android.jar'
$jbr = 'C:\Program Files\Android\Android Studio\jbr'
$javac = Join-Path $jbr 'bin\javac.exe'
$keytool = Join-Path $jbr 'bin\keytool.exe'
$aapt2 = Join-Path $bt 'aapt2.exe'
$d8 = Join-Path $bt 'd8.bat'
$zipalign = Join-Path $bt 'zipalign.exe'
$apksigner = Join-Path $bt 'apksigner.bat'
$build = Join-Path $root 'build'
if (Test-Path $build) { Remove-Item $build -Recurse -Force }
New-Item -ItemType Directory -Force -Path $build, (Join-Path $build 'gen'), (Join-Path $build 'classes'), (Join-Path $build 'dex'), (Join-Path $build 'apk') | Out-Null
$env:JAVA_HOME = $jbr
$env:Path = (Join-Path $jbr 'bin') + ';' + $env:Path

Write-Host '== aapt2 compile =='
$resZip = Join-Path $build 'res.zip'
& $aapt2 compile --dir (Join-Path $root 'res') -o $resZip
if ($LASTEXITCODE -ne 0) { throw 'aapt2 compile failed' }

Write-Host '== aapt2 link =='
$stageAssets = Join-Path $build 'assets'
New-Item -ItemType Directory -Force -Path $stageAssets | Out-Null
Copy-Item -Path (Join-Path $root 'assets\*') -Destination $stageAssets -Recurse -Force
# Bundle the same Magisk payload the root chain downloads so Fix Zygisk can
# re-enable Zygisk without depending on a fresh network payload download.
Copy-Item -LiteralPath (Join-Path $root '..\payload\singularity_magisk.sh') -Destination (Join-Path $stageAssets 'zygisk_magisk.sh') -Force
# Also bundle the root guard so an installed APK applies its matching policy-DB
# repair instead of a stale cached payload download.
Copy-Item -LiteralPath (Join-Path $root '..\payload\guard.sh') -Destination (Join-Path $stageAssets 'root_guard.sh') -Force
$baseApk = Join-Path $build 'base.apk'
& $aapt2 link -o $baseApk -I $androidJar --manifest (Join-Path $root 'AndroidManifest.xml') -R $resZip -A $stageAssets --java (Join-Path $build 'gen') --auto-add-overlay --min-sdk-version 30 --target-sdk-version 34
if ($LASTEXITCODE -ne 0) { throw 'aapt2 link failed' }

Write-Host '== javac =='
$javaFiles = @(Get-ChildItem -Recurse -Filter *.java (Join-Path $root 'java') | ForEach-Object { $_.FullName })
$genJava = @(Get-ChildItem -Recurse -Filter *.java (Join-Path $build 'gen') -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName })
$allJava = $javaFiles + $genJava
$classArgs = @('--release', '17', '-classpath', $androidJar, '-encoding', 'UTF-8', '-d', (Join-Path $build 'classes'))
$classArgs += $allJava
& $javac @classArgs
if ($LASTEXITCODE -ne 0) { throw 'javac failed' }

Write-Host '== d8 =='
$classFiles = @(Get-ChildItem -Recurse -Filter *.class (Join-Path $build 'classes') | ForEach-Object { $_.FullName })
$dexDir = Join-Path $build 'dex'
& $d8 --release --lib $androidJar --min-api 30 --output $dexDir @classFiles
if ($LASTEXITCODE -ne 0) { throw 'd8 failed' }

Write-Host '== package APK =='
$unaligned = Join-Path $build 'unaligned.apk'
Copy-Item $baseApk $unaligned -Force
Add-Type -AssemblyName System.IO.Compression.FileSystem
$zip = [System.IO.Compression.ZipFile]::Open($unaligned, 'Update')
function Add-ZipFile($zip, $src, $entryName) {
    $entry = $zip.GetEntry($entryName)
    if ($entry) { $entry.Delete() }
    [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $src, $entryName)
}
Add-ZipFile $zip (Join-Path $dexDir 'classes.dex') 'classes.dex'
Add-ZipFile $zip (Join-Path $root 'libs\arm64-v8a\libadb.so') 'lib/arm64-v8a/libadb.so'
$zip.Dispose()

$aligned = Join-Path $build 'aligned.apk'
& $zipalign -f 4 $unaligned $aligned
if ($LASTEXITCODE -ne 0) { throw 'zipalign failed' }

$ks = Join-Path $root 'debug.keystore'
if (-not (Test-Path $ks)) {
    & $keytool -genkeypair -keystore $ks -alias eureka -storepass android -keypass android -keyalg RSA -keysize 2048 -validity 10000 -dname 'CN=EureKa.root' -noprompt | Out-Null
}
$outApk = Join-Path $root 'EureKa.root.apk'
& $apksigner sign --ks $ks --ks-key-alias eureka --ks-pass pass:android --key-pass pass:android --out $outApk $aligned
if ($LASTEXITCODE -ne 0) { throw 'apksigner failed' }
& $apksigner verify --verbose $outApk | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'apksigner verify failed' }
Write-Host "BUILT $outApk ($((Get-Item $outApk).Length) bytes)"
