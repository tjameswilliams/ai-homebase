#!/usr/bin/env bash
# Wrap a built homebase-desktop binary as Homebase.app.
#
# Usage: packaging/macos/bundle.sh <binary> <version> <out-dir>
#
# Writes <out-dir>/Homebase.app. Runs on macOS: the icon is made with sips
# and iconutil, and the app is signed with codesign.
#
# The signature is ad hoc: it names nobody, and it is what an Apple silicon
# Mac needs to run the program at all. The app is not notarized, so a copy
# that a browser downloaded is stopped by Gatekeeper until its owner allows
# it; one that Homebrew or tar unpacked is not.
set -euo pipefail

BINARY="${1:?usage: bundle.sh <binary> <version> <out-dir>}"
VERSION="${2:?usage: bundle.sh <binary> <version> <out-dir>}"
OUT="${3:?usage: bundle.sh <binary> <version> <out-dir>}"
HERE="$(cd "$(dirname "$0")" && pwd)"
IDENTIFIER=io.github.tjameswilliams.homebase

APP="$OUT/Homebase.app"
rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp "$BINARY" "$APP/Contents/MacOS/homebase-desktop"

# Every size the system asks an icon for, from the one drawing.
ICONSET="$(mktemp -d)/Homebase.iconset"
mkdir -p "$ICONSET"
for size in 16 32 128 256 512; do
    sips -z "$size" "$size" "$HERE/icon-1024.png" --out "$ICONSET/icon_${size}x${size}.png" >/dev/null
    sips -z "$((size * 2))" "$((size * 2))" "$HERE/icon-1024.png" --out "$ICONSET/icon_${size}x${size}@2x.png" >/dev/null
done
iconutil --convert icns --output "$APP/Contents/Resources/Homebase.icns" "$ICONSET"
rm -rf "$(dirname "$ICONSET")"

cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleName</key>
    <string>Homebase</string>
    <key>CFBundleDisplayName</key>
    <string>Homebase</string>
    <key>CFBundleIdentifier</key>
    <string>$IDENTIFIER</string>
    <key>CFBundleExecutable</key>
    <string>homebase-desktop</string>
    <key>CFBundleIconFile</key>
    <string>Homebase</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>CFBundleInfoDictionaryVersion</key>
    <string>6.0</string>
    <key>CFBundleShortVersionString</key>
    <string>$VERSION</string>
    <key>CFBundleVersion</key>
    <string>$VERSION</string>
    <key>LSMinimumSystemVersion</key>
    <string>${MACOSX_DEPLOYMENT_TARGET:-11.0}</string>
    <key>LSApplicationCategoryType</key>
    <string>public.app-category.developer-tools</string>
    <key>NSHighResolutionCapable</key>
    <true/>
</dict>
</plist>
PLIST

codesign --force --sign - --identifier "$IDENTIFIER" "$APP"
echo "built $APP"
