#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
APP_PATH="/Applications/RedLoop.app"

chmod +x "$REPO_DIR/scripts/launch-redloop.sh"

# Build a native macOS .app bundle (no AppleScript permissions needed)
rm -rf "$APP_PATH"
mkdir -p "$APP_PATH/Contents/MacOS" "$APP_PATH/Contents/Resources"

cat > "$APP_PATH/Contents/Info.plist" << 'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleExecutable</key>
  <string>RedLoop</string>
  <key>CFBundleIconFile</key>
  <string>RedLoop</string>
  <key>CFBundleIdentifier</key>
  <string>dev.redloop.browser</string>
  <key>CFBundleName</key>
  <string>RedLoop</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>1.0.0</string>
  <key>LSMinimumSystemVersion</key>
  <string>12.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
PLIST

cat > "$APP_PATH/Contents/MacOS/launcher.c" << LAUNCHER_C
#include <unistd.h>
int main(void) {
    execl("/bin/bash", "bash", "$REPO_DIR/scripts/launch-redloop.sh", (char *)NULL);
    return 1;
}
LAUNCHER_C
clang -O2 "$APP_PATH/Contents/MacOS/launcher.c" -o "$APP_PATH/Contents/MacOS/RedLoop"
rm -f "$APP_PATH/Contents/MacOS/launcher.c"
chmod +x "$APP_PATH/Contents/MacOS/RedLoop"

# Generate custom Obsidian + Kali-Red RedLoop .icns icon
ICON_TMP="$(mktemp -d)"
python3 - "$ICON_TMP/icon_1024.png" << 'PY'
import struct, sys, zlib

size = 256
cx = cy = size / 2.0
rows = []
for y in range(size):
    row = bytearray([0])
    for x in range(size):
        dx = abs(x - cx)
        dy = abs(y - cy)
        corner = 52.0
        in_x = max(0.0, dx - (cx - corner))
        in_y = max(0.0, dy - (cy - corner))
        if (in_x * in_x + in_y * in_y) ** 0.5 > corner:
            row.extend((0, 0, 0, 0))
            continue

        r = ((x - cx) ** 2 + (y - cy) ** 2) ** 0.5
        if 58 <= r <= 82:
            row.extend((239, 68, 68, 255))
        elif r < 28:
            row.extend((248, 113, 113, 255))
        elif 82 < r <= 94:
            row.extend((90, 20, 24, 255))
        else:
            row.extend((14, 14, 18, 255))
    rows.append(bytes(row))

raw = b"".join(rows)
def chunk(tag: bytes, data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)

ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr) + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b"")
with open(sys.argv[1], "wb") as f:
    f.write(png)
PY

ICONSET="$ICON_TMP/RedLoop.iconset"
mkdir -p "$ICONSET"
for px in 16 32 64 128 256; do
  sips -z "$px" "$px" "$ICON_TMP/icon_1024.png" --out "$ICONSET/icon_${px}x${px}.png" >/dev/null
  px2=$((px * 2))
  sips -z "$px2" "$px2" "$ICON_TMP/icon_1024.png" --out "$ICONSET/icon_${px}x${px}@2x.png" >/dev/null
done
iconutil -c icns "$ICONSET" -o "$APP_PATH/Contents/Resources/RedLoop.icns"
rm -rf "$ICON_TMP"

codesign --force --deep --sign - "$APP_PATH" >/dev/null 2>&1 || true
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$APP_PATH" >/dev/null 2>&1 || true
touch "$APP_PATH"
echo "Installed $APP_PATH successfully!"
