#!/bin/sh
# Builds the Linux programs (peddlerd, peddlerctl, speech) in a container
# and puts them in target/linux/<architecture>/, with the files needed to
# install the server beside them.
#
#   tools/linux/build.sh [amd64|arm64]     (default amd64)
#
# Needs Docker. The container is always of the Docker host's own
# architecture. For the other architecture it cross-compiles: running a
# compiler under emulation is slow, and the C compiler crashes there on
# one of the cryptography library's files. The compiler's output and the
# downloaded crates are kept in Docker volumes between runs.
set -eu

arch=${1:-amd64}
case $arch in
    amd64) triple=x86_64-unknown-linux-gnu gnu=x86_64-linux-gnu ;;
    arm64) triple=aarch64-unknown-linux-gnu gnu=aarch64-linux-gnu ;;
    *) echo "usage: build.sh [amd64|arm64]" >&2; exit 2 ;;
esac
root=$(cd "$(dirname "$0")/../.." && pwd)
out="$root/target/linux/$arch"
mkdir -p "$out"
docker run --rm \
    -v "$root":/src:ro -v "$out":/out \
    -v fsp-build-target:/target -v fsp-build-registry:/usr/local/cargo/registry \
    -e CARGO_TARGET_DIR=/target -e TRIPLE=$triple -e GNU=$gnu -w /src rust:1-bookworm \
    sh -c '
        set -eu
        if [ "$(rustc -vV | sed -n "s/^host: //p")" != "$TRIPLE" ]; then
            apt-get update -qq > /dev/null
            # The package is named with a hyphen where the tool has an
            # underscore (x86-64, x86_64).
            apt-get install -y -qq gcc-$(echo $GNU | tr _ -) > /dev/null 2>&1
            rustup target add $TRIPLE > /dev/null 2>&1
            upper=$(echo $TRIPLE | tr "a-z-" "A-Z_")
            export CARGO_TARGET_${upper}_LINKER=$GNU-gcc
            export CC_$(echo $TRIPLE | tr - _)=$GNU-gcc
            export AR_$(echo $TRIPLE | tr - _)=$GNU-ar
        fi
        cargo build --locked --release --target $TRIPLE -p peddlerd -p peddlerctl -p speech
        cp /target/$TRIPLE/release/peddlerd /target/$TRIPLE/release/peddlerctl /target/$TRIPLE/release/speech /out/'
cp "$root/server/linux/packaging/install.sh" "$root/server/linux/packaging/peddlerd.service" \
    "$root/server/linux/packaging/peddlerd.conf" "$out/"
echo "built $out"
