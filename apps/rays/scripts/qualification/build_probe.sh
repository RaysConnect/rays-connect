#!/bin/sh
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/../../" && pwd)
SDK=${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Library/Android/sdk}}
BT="$SDK/build-tools/36.0.0"
PLATFORM="$SDK/platforms/android-36/android.jar"
JDK=${JAVA_HOME:-/Applications/Android Studio.app/Contents/jbr/Contents/Home}
export JAVA_HOME="$JDK"
export PATH="$JDK/bin:$PATH"
OUT=${1:-/tmp/rays-qualification.apk}
WORK=$(mktemp -d /tmp/rays-qualification-build.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/classes" "$WORK/dex"
mkdir -p "$WORK/res/drawable"
cp "$ROOT/public/rays-connect-mark.png" "$WORK/res/drawable/rays_probe_icon.png"
"$BT/aapt2" compile --dir "$WORK/res" -o "$WORK/resources.zip"
"$JDK/bin/javac" -source 8 -target 8 -classpath "$PLATFORM" -d "$WORK/classes" "$ROOT/scripts/qualification/src/com/rays/qualification/ProbeActivity.java"
"$BT/d8" --lib "$PLATFORM" --output "$WORK/dex" "$WORK/classes/com/rays/qualification/ProbeActivity.class"
"$BT/aapt2" link -o "$WORK/base.apk" -I "$PLATFORM" -R "$WORK/resources.zip" --manifest "$ROOT/scripts/qualification/AndroidManifest.xml" --min-sdk-version 23 --target-sdk-version 28 --version-code 1 --version-name 1.0
(cd "$WORK/dex" && zip -q "$WORK/base.apk" classes.dex)
"$BT/zipalign" -f 4 "$WORK/base.apk" "$WORK/aligned.apk"
"$JDK/bin/keytool" -genkeypair -keystore "$WORK/qualification.keystore" -storepass qualification -keypass qualification -alias qualification -dname "CN=Rays temporary qualification only" -keyalg RSA -keysize 2048 -validity 30 >/dev/null 2>&1
"$BT/apksigner" sign --ks "$WORK/qualification.keystore" --ks-pass pass:qualification --key-pass pass:qualification --out "$OUT" "$WORK/aligned.apk"
"$BT/apksigner" verify --verbose "$OUT"
echo "APK: $OUT"
