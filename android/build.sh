#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
sdk="${ANDROID_HOME:-${ANDROID_SDK_ROOT:?Set SDK path}}"; bt="$sdk/build-tools/35.0.0"; jar="$sdk/platforms/android-35/android.jar"
: "${COMMANDER_KEYSTORE:?Set keystore path}" "${COMMANDER_KEYPASS_FILE:?Set password file}"
test ! -e out
mkdir -p out/{classes,dex,checks}
"$bt/aapt2" compile --dir res -o out/resources.zip
"$bt/aapt2" link -o out/base.apk --manifest AndroidManifest.xml -I "$jar" --min-sdk-version 26 --target-sdk-version 35 out/resources.zip
javac -encoding UTF-8 -source 8 -target 8 -classpath "$jar" -d out/classes $(find src -name '*.java')
javac -encoding UTF-8 -source 8 -target 8 -classpath "out/classes:$jar" -d out/checks $(find tests -name '*.java')
java -classpath "out/checks:out/classes:$jar" org.jnsystems.commander.RouteChecks
"$bt/d8" --min-api 26 --lib "$jar" --output out/dex $(find out/classes -name '*.class')
jar uf out/base.apk -C out/dex classes.dex
"$bt/zipalign" -f 4 out/base.apk out/aligned.apk
"$bt/apksigner" sign --ks "$COMMANDER_KEYSTORE" --ks-key-alias commander --ks-pass "file:$COMMANDER_KEYPASS_FILE" --key-pass "file:$COMMANDER_KEYPASS_FILE" --out out/ConnectionCommander.apk out/aligned.apk
"$bt/apksigner" verify --verbose --print-certs out/ConnectionCommander.apk
sha256sum out/ConnectionCommander.apk
