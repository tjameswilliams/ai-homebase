#!/usr/bin/env bash
# Build a signed apt repository from a directory of .deb files: the
# homebase and homebase-desktop packages of each release.
#
# Usage: packaging/apt/build-repo.sh <deb-dir> <out-dir>
#
# The repository is signed with the secret key named by APT_SIGNING_KEY_ID,
# or with the only secret key in the keyring. Its public half is written to
# <out-dir>/key.asc for users to install. Needs apt-ftparchive (apt-utils)
# and gpg, so it runs on Debian or Ubuntu.
#
# The apt-repo workflow runs this over the packages of the latest releases
# and publishes <out-dir> as https://<owner>.github.io/<repo>/apt/.
set -euo pipefail

DEBS="${1:?usage: build-repo.sh <deb-dir> <out-dir>}"
OUT="${2:?usage: build-repo.sh <deb-dir> <out-dir>}"
SUITE=stable
COMPONENT=main
ARCHES="amd64 arm64"

KEY="${APT_SIGNING_KEY_ID:-$(gpg --batch --list-secret-keys --with-colons | awk -F: '$1 == "fpr" { print $10; exit }')}"
[ -n "$KEY" ] || { echo "error: no secret key in the gpg keyring to sign with" >&2; exit 1; }

POOL="$OUT/pool/$COMPONENT/h/homebase"
mkdir -p "$POOL"
cp "$DEBS"/*.deb "$POOL/"

cd "$OUT"
for arch in $ARCHES; do
    dir="dists/$SUITE/$COMPONENT/binary-$arch"
    mkdir -p "$dir"
    apt-ftparchive --arch "$arch" packages pool > "$dir/Packages"
    gzip -9 --keep --force --no-name "$dir/Packages"
done

apt-ftparchive \
    -o APT::FTPArchive::Release::Origin=homebase \
    -o APT::FTPArchive::Release::Label=homebase \
    -o APT::FTPArchive::Release::Suite="$SUITE" \
    -o APT::FTPArchive::Release::Codename="$SUITE" \
    -o APT::FTPArchive::Release::Architectures="$ARCHES" \
    -o APT::FTPArchive::Release::Components="$COMPONENT" \
    release "dists/$SUITE" > Release.tmp
mv Release.tmp "dists/$SUITE/Release"

gpg --batch --yes --local-user "$KEY" --clearsign \
    --output "dists/$SUITE/InRelease" "dists/$SUITE/Release"
gpg --batch --yes --local-user "$KEY" --armor --detach-sign \
    --output "dists/$SUITE/Release.gpg" "dists/$SUITE/Release"
gpg --batch --armor --export "$KEY" > key.asc

echo "built apt repository in $OUT, signed with $KEY"
