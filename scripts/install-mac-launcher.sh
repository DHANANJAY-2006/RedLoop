#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_DIR="$(cd "$SCRIPT_DIR/.." && pwd)"
APP_PATH="/Applications/RedLoop.app"

chmod +x "$REPO_DIR/scripts/launch-redloop.sh"

# Build lightweight AppleScript app bundle in /Applications/RedLoop.app
rm -rf "$APP_PATH"
osacompile -o "$APP_PATH" -e "do shell script \"bash '$REPO_DIR/scripts/launch-redloop.sh' >/dev/null 2>&1 &\""

# Generate a custom Obsidian + Kali-Red RedLoop .icns app icon using Python + sips + iconutil
ICON_TMP="$(mktemp -d)"
python3 - "$ICON_TMP/icon_1024.png" << 'PY'
import struct, sys, zlib

size = 256
cx = cy = size / 2.0
rows = []
for y in range(size):
    row = bytearray([0])  # filter type 0
    for x in range(size):
        dx = abs(x - cx)
        dy = abs(y - cy)
        # Rounded square squircle mask
        corner = 52.0
        in_x = max(0.0, dx - (cx - corner))
        in_y = max(0.0, dy - (cy - corner))
        dist_edge = (in_x * in_x + in_y * in_y) ** 0.5
        if dist_edge > corner:
            row.extend((0, 0, 0, 0))
            continue

        # Radial distance from center for RedLoop ring & core
        r = ((x - cx) ** 2 + (y - cy) ** 2) ** 0.5
        if 58 <= r <= 82:
            # Crimson outer loop ring
            row.extend((239, 68, 68, 255))
        elif r < 28:
            # Bright scarlet core dot
            row.extend((248, 113, 113, 255))
        elif 82 < r <= 94:
            # Subtle dark red glow
            row.extend((90, 20, 24, 255))
        else:
            # Obsidian background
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
iconutil -c icns "$ICONSET" -o "$APP_PATH/Contents/Resources/applet.icns"
rm -rf "$ICON_TMP"

# Re-sign bundle after replacing icon and refresh Finder/Launchpad cache
codesign --force --deep --sign - "$APP_PATH" >/dev/null 2>&1 || true
touch "$APP_PATH"
echo "Installed $APP_PATH successfully!"
