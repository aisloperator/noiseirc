#!/bin/bash
# Builds Debian 13 packages of a tagged release, for amd64 and arm64, from a
# clean export of the tag (never the working tree), with the tag's Cargo.lock.
#
#     tools/build-deb.sh v0.2.0 [OUTPUT_DIR [ARCH...]]
#
# OUTPUT_DIR defaults to target/deb, and ARCH to both amd64 and arm64.
#
# Run it on Debian 13 amd64.  Needs dpkg-dev, a C compiler and Rust, and for
# arm64 what README.md lists for cross-compiling.
# Set CARGO_TARGET_DIR to share compiled crates between several builds.
set -euo pipefail
umask 022

tag=${1:?usage: build-deb.sh TAG [OUTPUT_DIR [ARCH...]]}
repo=$(git rev-parse --show-toplevel)
out=$(realpath -m "${2:-$repo/target/deb}")

version=${tag#v}
revision=1
arches=("${@:3}")
[ ${#arches[@]} -gt 0 ] || arches=(amd64 arm64)

rust_target() {
    case $1 in
        amd64) echo x86_64-unknown-linux-gnu ;;
        arm64) echo aarch64-unknown-linux-gnu ;;
        *) echo "unsupported architecture: $1" >&2; return 1 ;;
    esac
}
targets=()
for arch in "${arches[@]}"; do
    rust=$(rust_target "$arch")
    targets+=(--target "$rust")
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
src=$work/src
mkdir -p "$src" "$out"
git -C "$repo" archive "$tag" | tar -x -C "$src"

toml_version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$src/Cargo.toml" | head -n 1)
if [ "$toml_version" != "$version" ]; then
    echo "$tag: Cargo.toml says version $toml_version" >&2
    exit 1
fi

# The app's version must be the server version in which the app last changed.
client_version() { git -C "$repo" show "$1:web/app.js" | sed -n "s/^const CLIENT_VERSION = '\(.*\)';/\1/p"; }
client=$(client_version "$tag")
if [ -n "$client" ]; then # Tags before 0.4.0 don't have one.
    previous=$(git -C "$repo" describe --tags --abbrev=0 "$tag^")
    if git -C "$repo" diff --quiet "$previous" "$tag" -- web ':!web/index.html' ':!web/site.css'; then
        expected=$(client_version "$previous")
    else
        expected=$version
    fi
    if [ "$client" != "$expected" ]; then
        echo "$tag: CLIENT_VERSION in web/app.js is $client, but should be $expected" >&2
        exit 1
    fi
fi

# Keep this machine's paths out of the binary (panic messages include them).
cargo_home=${CARGO_HOME:-$HOME/.cargo}
export RUSTFLAGS="--remap-path-prefix=$src=/noiseirc --remap-path-prefix=$cargo_home=/cargo"
export CFLAGS="-ffile-prefix-map=$cargo_home=/cargo"
SOURCE_DATE_EPOCH=$(git -C "$repo" log -1 --format=%ct "$tag^{commit}")
export SOURCE_DATE_EPOCH
target=${CARGO_TARGET_DIR:-$src/target}
(cd "$src" && CARGO_TARGET_DIR=$target cargo build --release --locked "${targets[@]}")

# dpkg-shlibdeps insists on running where it can see a debian/control.
mkdir "$work/debian"
touch "$work/debian/control"

# The packages that a binary's shared libraries come from.
shlib_depends() {
    local arch=$1 binary=$2 depends glibc
    if [ "$arch" = "$(dpkg --print-architecture)" ]; then
        depends=$(cd "$work" && dpkg-shlibdeps -O "$binary" 2>/dev/null)
    else
        # This finds the cross-compiler's libraries, and names their packages
        # like libc6:arm64 or libgcc-s1-arm64-cross.  For glibc it gives the
        # version installed here, not the oldest one the binary works with.
        depends=$(cd "$work" && DEB_HOST_ARCH=$arch dpkg-shlibdeps \
            -l/usr/aarch64-linux-gnu/lib -O "$binary" 2>/dev/null)
        glibc=$(aarch64-linux-gnu-objdump -T "$binary" |
            grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -Vu | tail -n 1)
        depends=$(sed "s/-$arch-cross//g; s/:$arch//g; s/libc6 ([^)]*)/libc6 (>= $glibc)/" <<< "$depends")
    fi
    depends=${depends#shlibs:Depends=}
    [[ $depends == *libc6* ]] || { echo "can't find the $arch dependencies" >&2; return 1; }
    echo "$depends"
}

for arch in "${arches[@]}"; do
    deb=noiseirc_$version-${revision}_$arch.deb
    root=$work/root-$arch
    mkdir -p "$root/DEBIAN"
    rust=$(rust_target "$arch")

    install -D -m 755 "$target/$rust/release/noiseirc" "$root/usr/bin/noiseirc"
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

    depends=$(shlib_depends "$arch" "$root/usr/bin/noiseirc")

    cat > "$root/DEBIAN/control" <<EOF
Package: noiseirc
Version: $version-$revision
Section: net
Priority: optional
Architecture: $arch
Installed-Size: $(du -sk --exclude=DEBIAN "$root" | cut -f1)
Depends: $depends, adduser, debconf (>= 0.5) | debconf-2.0
Maintainer: AI Sloperator <me@aisloperator.com>
Homepage: https://www.aisloperator.com/
Description: mobile-first IRC web app with a built-in bouncer
 NoiseIRC is one server program that serves an IRC web app, which also opens
 offline, and keeps its users connected to IRC while the app is closed.
EOF

    dpkg-deb --root-owner-group -Zxz --build "$root" "$out/$deb" > /dev/null
    echo "$out/$deb"
done
