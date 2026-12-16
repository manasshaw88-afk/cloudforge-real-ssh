#!/usr/bin/env bash
set -euo pipefail

ANDROID_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT_DIR="$(dirname "$ANDROID_DIR")"
ANDROID_JAR="${ANDROID_JAR:-$HOME/android-sdk/android-34/android.jar}"
BUILD_DIR="$ANDROID_DIR/build"
KEYSTORE="$ANDROID_DIR/cloudforge-debug.jks"
OUT_APK="$ROOT_DIR/CloudForge-Free-VPS.apk"

if [ ! -f "$ANDROID_JAR" ]; then
  echo "Missing android.jar at $ANDROID_JAR" >&2
  exit 1
fi

rm -rf "$BUILD_DIR"
mkdir -p "$BUILD_DIR/gen" "$BUILD_DIR/classes" "$BUILD_DIR/dex"

echo "[1/5] Compiling Android resources..."
aapt2 compile --dir "$ANDROID_DIR/res" -o "$BUILD_DIR/res.zip"

echo "[2/5] Linking manifest, resources, and assets..."
aapt2 link \
  -o "$BUILD_DIR/base.apk" \
  -I "$ANDROID_JAR" \
  --manifest "$ANDROID_DIR/AndroidManifest.xml" \
  -A "$ANDROID_DIR/assets" \
  --java "$BUILD_DIR/gen" \
  "$BUILD_DIR/res.zip" \
  --auto-add-overlay

echo "[3/5] Compiling Java sources..."
javac --release 11 \
  -classpath "$ANDROID_JAR" \
  -d "$BUILD_DIR/classes" \
  $(find "$BUILD_DIR/gen" "$ANDROID_DIR/src" -name '*.java')

echo "[4/5] Compiling DEX bytecode..."
d8 --min-api 24 \
  --lib "$ANDROID_JAR" \
  --output "$BUILD_DIR/dex" \
  $(find "$BUILD_DIR/classes" -name '*.class')

echo "[5/5] Aligning and signing APK..."
python3 - "$BUILD_DIR/base.apk" "$BUILD_DIR/dex/classes.dex" "$BUILD_DIR/unsigned.apk" <<'PY'
import sys, zipfile
base_apk, dex_path, out_apk = sys.argv[1], sys.argv[2], sys.argv[3]
with zipfile.ZipFile(base_apk, 'r') as zin, zipfile.ZipFile(out_apk, 'w') as zout:
    offset = 0
    for item in zin.infolist():
        data = zin.read(item.filename)
        fn_bytes = item.filename.encode('utf-8')
        extra = b''
        if item.compress_type == zipfile.ZIP_STORED:
            header_end = offset + 30 + len(fn_bytes)
            pad = (4 - (header_end % 4)) % 4
            if pad:
                extra = b'\x00' * pad
        new_info = zipfile.ZipInfo(item.filename, date_time=item.date_time)
        new_info.compress_type = item.compress_type
        new_info.extra = extra
        zout.writestr(new_info, data, compress_type=item.compress_type)
        offset = zout.fp.tell()
    zout.write(dex_path, 'classes.dex', compress_type=zipfile.ZIP_DEFLATED)
PY

if [ ! -f "$KEYSTORE" ]; then
  keytool -genkeypair -v \
    -keystore "$KEYSTORE" \
    -alias cloudforge \
    -keyalg RSA -keysize 2048 \
    -validity 10000 \
    -storepass cloudforge123 \
    -keypass cloudforge123 \
    -dname "CN=CloudForge, OU=Mobile, O=CloudForgeVPS, L=Local, ST=Local, C=US"
fi

apksigner sign \
  --ks "$KEYSTORE" \
  --ks-key-alias cloudforge \
  --ks-pass pass:cloudforge123 \
  --key-pass pass:cloudforge123 \
  --out "$OUT_APK" \
  "$BUILD_DIR/unsigned.apk"

chmod 644 "$OUT_APK"
apksigner verify --verbose "$OUT_APK"
ls -lh "$OUT_APK"
