#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
# The public lab build has no distribution identity or private signing data.
# Build both architectures, verify actual executable on the CI host.
swift build -c release --product CommanderMac --arch arm64 --arch x86_64
bin="$(swift build -c release --product CommanderMac --arch arm64 --arch x86_64 --show-bin-path)/CommanderMac"
test -x "$bin"
lipo "$bin" -verify_arch arm64 x86_64
lipo "$bin" -archs
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
app="$work/Connection Commander.app"
mkdir -p "$app/Contents/MacOS"
cp "$bin" "$app/Contents/MacOS/CommanderMac"
cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Connection Commander</string>
<key>CFBundleDisplayName</key><string>Connection Commander (Lab)</string>
<key>CFBundleIdentifier</key><string>org.jnsystems.commander.macos.lab</string>
<key>CFBundleExecutable</key><string>CommanderMac</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>0.1.0</string>
<key>CFBundleVersion</key><string>1</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
<key>NSLocalNetworkUsageDescription</key><string>Checks explicitly selected remote services on your network.</string>
<key>NSHighResolutionCapable</key><true/>
</dict></plist>
PLIST
plutil -lint "$app/Contents/Info.plist"
codesign --force --sign - "$app"
codesign --verify --strict --verbose=2 "$app"
"$app/Contents/MacOS/CommanderMac" --smoke-test
mkdir -p dist
ditto -c -k --sequesterRsrc --keepParent "$app" dist/ConnectionCommander-macOS-Lab.zip
cp MACOS-LAB.md dist/README.md
(cd dist && shasum -a 256 ConnectionCommander-macOS-Lab.zip README.md > SHA256SUMS)
