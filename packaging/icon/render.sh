#!/usr/bin/env bash
# Draw the icon's other sizes from homebase.svg. Run it after changing the
# drawing, and commit what it writes. Needs rsvg-convert (librsvg).
#
#   crates/desktop/assets/icon.png   the window's own icon, built into it
#   packaging/macos/icon-1024.png    what bundle.sh makes the app's icon from
set -euo pipefail
cd "$(dirname "$0")/../.."

rsvg-convert -w 256 -h 256 packaging/icon/homebase.svg -o crates/desktop/assets/icon.png
rsvg-convert -w 1024 -h 1024 packaging/icon/homebase.svg -o packaging/macos/icon-1024.png
