#!/usr/bin/env bash
# Build the release artifacts for one target into dist/:
#
#   homebase-v<version>-<target>.tar.gz   the binary, README and licences
#   homebase_<version>-1_<arch>.deb       Linux targets only (needs cargo-deb)
#
# Usage: packaging/build-release.sh [<target>]     default: the host's target
#
# The release workflow runs this once per target; it works the same by hand.
set -euo pipefail
cd "$(dirname "$0")/.."

TARGET="${1:-$(rustc -vV | sed -n 's/^host: //p')}"
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' crates/homebase/Cargo.toml | head -1)
TARGET_DIR="${CARGO_TARGET_DIR:-target}"

cargo build --release --locked -p homebase --target "$TARGET"

mkdir -p dist
STAGE=$(mktemp -d)
trap 'rm -rf "$STAGE"' EXIT
cp "$TARGET_DIR/$TARGET/release/homebase" README.md LICENSE-MIT LICENSE-APACHE \
    homebase.example.toml "$STAGE/"
TARBALL="dist/homebase-v$VERSION-$TARGET.tar.gz"
tar -czf "$TARBALL" -C "$STAGE" .
echo "built $TARBALL"

case "$TARGET" in
*-linux-*)
    cargo deb --locked -p homebase --target "$TARGET" --no-build --output dist/
    ;;
esac
