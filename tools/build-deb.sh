#!/bin/bash
# Builds a .deb of a tagged release for the system it runs on, from a clean
# export of the tag (never the working tree), with the tag's Cargo.lock.
#
#     tools/build-deb.sh v0.1.0 [OUTPUT_DIR]     # default: target/deb
#
# Set CARGO_TARGET_DIR to share compiled crates between several builds.
# Needs dpkg-dev (dpkg-deb, dpkg-shlibdeps), a C compiler and Rust.
set -euo pipefail
umask 022

tag=${1:?usage: build-deb.sh TAG [OUTPUT_DIR]}
repo=$(git rev-parse --show-toplevel)
out=$(realpath -m "${2:-$repo/target/deb}")

version=${tag#v}
revision=1
arch=$(dpkg --print-architecture)
deb=noiseirc_$version-${revision}_$arch.deb

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
src=$work/src
root=$work/root
mkdir -p "$src" "$root/DEBIAN" "$out"
git -C "$repo" archive "$tag" | tar -x -C "$src"

toml_version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$src/Cargo.toml" | head -n 1)
if [ "$toml_version" != "$version" ]; then
    echo "$tag: Cargo.toml says version $toml_version" >&2
    exit 1
fi

# Keep this machine's paths out of the binary (panic messages include them).
cargo_home=${CARGO_HOME:-$HOME/.cargo}
export RUSTFLAGS="--remap-path-prefix=$src=/noiseirc --remap-path-prefix=$cargo_home=/cargo"
export CFLAGS="-ffile-prefix-map=$cargo_home=/cargo"
SOURCE_DATE_EPOCH=$(git -C "$repo" log -1 --format=%ct "$tag^{commit}")
export SOURCE_DATE_EPOCH
target=${CARGO_TARGET_DIR:-$src/target}
(cd "$src" && CARGO_TARGET_DIR=$target cargo build --release --locked)

install -D -m 755 "$target/release/noiseirc" "$root/usr/bin/noiseirc"
install -D -m 644 "$src/packaging/debian/noiseirc.service" \
    "$root/usr/lib/systemd/system/noiseirc.service"
install -m 755 "$src"/packaging/debian/{config,postinst,prerm,postrm} "$root/DEBIAN/"
install -m 644 "$src/packaging/debian/templates" "$root/DEBIAN/"

doc=$root/usr/share/doc/noiseirc
install -D -m 644 "$src/README.md" "$doc/README.md"
cat > "$doc/copyright" <<EOF
NoiseIRC
Created by AI Sloperator with Claude Code.
https://www.aisloperator.com/

Portions Copyright.  No license is given.
EOF
cat <<EOF | gzip -9n > "$doc/changelog.Debian.gz"
noiseirc ($version-$revision) trixie; urgency=medium

  * Release $version.

 -- AI Sloperator <me@aisloperator.com>  $(date -u -R -d "@$SOURCE_DATE_EPOCH")
EOF

# dpkg-shlibdeps insists on running where it can see a debian/control.
mkdir "$work/debian"
touch "$work/debian/control"
shlib_depends=$(cd "$work" && dpkg-shlibdeps -O "$root/usr/bin/noiseirc" 2>/dev/null \
    | sed -n 's/^shlibs:Depends=//p')

cat > "$root/DEBIAN/control" <<EOF
Package: noiseirc
Version: $version-$revision
Section: net
Priority: optional
Architecture: $arch
Installed-Size: $(du -sk --exclude=DEBIAN "$root" | cut -f1)
Depends: $shlib_depends, adduser, debconf (>= 0.5) | debconf-2.0
Maintainer: AI Sloperator <me@aisloperator.com>
Homepage: https://www.aisloperator.com/
Description: mobile-first IRC web app with a built-in bouncer
 NoiseIRC is one server program that serves an IRC web app, which also opens
 offline, and keeps its users connected to IRC while the app is closed.
EOF

dpkg-deb --root-owner-group -Zxz --build "$root" "$out/$deb" > /dev/null
echo "$out/$deb"
