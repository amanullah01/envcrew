#!/bin/sh
# Build a .deb from an already compiled static Linux binary.
# Usage: packaging/build-deb.sh <binary> <amd64|arm64> <output.deb>
set -eu
umask 022

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <binary> <amd64|arm64> <output.deb>" >&2
  exit 2
fi
binary=$1
arch=$2
output=$3

case "$arch" in
  amd64 | arm64) ;;
  *) echo "unsupported architecture: $arch" >&2; exit 2 ;;
esac

root=$(cd "$(dirname "$0")/.." && pwd)
field() { sed -n "s/^$1 = \"\(.*\)\"\$/\1/p" "$root/Cargo.toml" | head -n 1; }
# Debian sorts "~" before the final release, so 1.0.0-rc.1 becomes 1.0.0~rc.1.
version=$(field version | tr - '~')
maintainer=$(sed -n 's/^authors = \["\([^"]*\)".*/\1/p' "$root/Cargo.toml")
if [ -z "$version" ] || [ -z "$maintainer" ]; then
  echo "could not read version or authors from Cargo.toml" >&2
  exit 1
fi

stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
chmod 755 "$stage"
doc="$stage/usr/share/doc/envcrew"
install -d -m 755 "$stage/DEBIAN" "$stage/usr/bin" "$doc"
install -m 755 "$binary" "$stage/usr/bin/envcrew"
install -m 644 "$root/LICENSE-MIT" "$root/LICENSE-APACHE" "$root/README.md" "$doc/"
cat > "$doc/copyright" <<EOF
Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
Upstream-Name: envcrew
Source: $(field repository)

Files: *
Copyright: 2026 Amanullah Aman and the envcrew contributors
License: MIT or Apache-2.0
 The full texts are in LICENSE-MIT and LICENSE-APACHE in this directory.
EOF
chmod 644 "$doc/copyright"

cat > "$stage/DEBIAN/control" <<EOF
Package: envcrew
Version: $version
Architecture: $arch
Maintainer: $maintainer
Installed-Size: $(du -sk "$stage/usr" | cut -f1)
Section: utils
Priority: optional
Homepage: $(field repository)
Description: Commit encrypted .env secrets to Git using GitHub SSH keys
 envcrew encrypts .env files for a team with age and the SSH keys its
 members already have on GitHub. It needs no cloud service or account.
EOF

# xz, because dpkg on Debian 11 and Ubuntu 20.04 cannot read zstd packages.
dpkg-deb --root-owner-group -Zxz --build "$stage" "$output"
