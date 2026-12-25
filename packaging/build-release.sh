#!/usr/bin/env bash
# Build the release artifacts for one target into dist/:
#
#   homebase-v<version>-<target>.tar.gz        the gateway and the desktop
#                                              window, README and licences
#   homebase_<version>-1_<arch>.deb            Linux targets only (needs
#   homebase-desktop_<version>-1_<arch>.deb    cargo-deb)
#
# In the tarball the window is Homebase.app on macOS, and on Linux the
# homebase-desktop binary with its desktop entry and icon.
#
# Usage: packaging/build-release.sh [<target>]     default: the host's target
#
# The release workflow runs this once per target; it works the same by hand.
set -euo pipefail
cd "$(dirname "$0")/.."

TARGET="${1:-$(rustc -vV | sed -n 's/^host: //p')}"
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' crates/homebase/Cargo.toml | head -1)
DESKTOP_VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' crates/desktop/Cargo.toml | head -1)
TARGET_DIR="${CARGO_TARGET_DIR:-target}"
BUILT="$TARGET_DIR/$TARGET/release"

if [ "$VERSION" != "$DESKTOP_VERSION" ]; then
    echo "error: homebase is $VERSION and homebase-desktop is $DESKTOP_VERSION; they are released together" >&2
    exit 1
fi

cargo build --release --locked -p homebase -p homebase-desktop --target "$TARGET"

mkdir -p dist
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
cp "$BUILT/homebase" README.md LICENSE-MIT LICENSE-APACHE homebase.example.toml "$STAGE/"
case "$TARGET" in
*-apple-*)
    packaging/macos/bundle.sh "$BUILT/homebase-desktop" "$VERSION" "$STAGE"
    ;;
*)
    cp "$BUILT/homebase-desktop" packaging/linux/homebase-desktop.desktop "$STAGE/"
    cp packaging/icon/homebase.svg "$STAGE/homebase-desktop.svg"
    ;;
esac
TARBALL="dist/homebase-v$VERSION-$TARGET.tar.gz"
tar -czf "$TARBALL" -C "$STAGE" .
echo "built $TARBALL"

case "$TARGET" in
*-linux-*)
    cargo deb --locked -p homebase --target "$TARGET" --no-build --output dist/
    cargo deb --locked -p homebase-desktop --target "$TARGET" --no-build --output dist/
    ;;
esac
