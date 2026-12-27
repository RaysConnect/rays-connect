param(
    [string]$Sdk = $env:ANDROID_HOME,
    [string]$Keystore = "$env:USERPROFILE/.android/debug.keystore",
    [string]$ProfilePath,
    [string]$Output = (Join-Path $PSScriptRoot '../../../../../.artifacts/android-background-test')
)
$ErrorActionPreference='Stop'
if (!$Sdk) { throw 'Set ANDROID_HOME or pass -Sdk' }
if (!$env:JAVA_HOME) { throw 'Set JAVA_HOME to JDK 17 or newer' }
$env:Path="$env:JAVA_HOME/bin;$env:Path"
New-Item -ItemType Directory -Force "$Output/classes","$Output/dex","$Output/assets" | Out-Null
if ($ProfilePath) { Copy-Item -LiteralPath $ProfilePath -Destination "$Output/assets/profile.json" -Force }
& "$env:JAVA_HOME/bin/javac.exe" -source 8 -target 8 -classpath "$Sdk/platforms/android-36/android.jar" -d "$Output/classes" "$PSScriptRoot/Setup.java"
if ($LASTEXITCODE) { throw 'Java compilation failed' }
$qaClasses=@(Get-ChildItem "$Output/classes/com/rays/qsqualification/*.class" | ForEach-Object FullName)
& "$Sdk/build-tools/36.0.0/d8.bat" --lib "$Sdk/platforms/android-36/android.jar" --output "$Output/dex" @qaClasses
if ($LASTEXITCODE) { throw 'DEX compilation failed' }
& "$Sdk/build-tools/36.0.0/aapt2.exe" link -o "$Output/base.apk" -I "$Sdk/platforms/android-36/android.jar" -A "$Output/assets" --manifest "$PSScriptRoot/AndroidManifest.xml" --min-sdk-version 24 --target-sdk-version 36
if ($LASTEXITCODE) { throw 'APK resource linking failed' }
& python -c "import zipfile; z=zipfile.ZipFile(r'$Output/base.apk','a'); z.write(r'$Output/dex/classes.dex','classes.dex'); z.close()"
if ($LASTEXITCODE) { throw 'APK assembly failed' }
& "$Sdk/build-tools/36.0.0/zipalign.exe" -f 4 "$Output/base.apk" "$Output/aligned.apk"
if ($LASTEXITCODE) { throw 'APK alignment failed' }
# This test targets development-signed builds only; never use the production signing key.
& "$Sdk/build-tools/36.0.0/apksigner.bat" sign --ks "$Keystore" --ks-pass pass:android --key-pass pass:android --out "$Output/background-test.apk" "$Output/aligned.apk"
if ($LASTEXITCODE) { throw 'APK signing failed' }
Write-Output "$Output/background-test.apk"
