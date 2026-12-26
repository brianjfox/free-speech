#!/bin/sh
# Installs the Free Speech server on a Linux machine over SSH, as root.
#
#   tools/linux/deploy.sh <ssh destination> <address:port> [<options for peddlerd>...]
#
# For example:
#   tools/linux/deploy.sh root@203.0.113.5 203.0.113.5:47600 --proxy --allow example.com
#
# Build first with tools/linux/build.sh. The machine's architecture is
# asked of it, and the matching build is sent.
set -eu

[ $# -ge 2 ] || { sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }
host=$1
shift
root=$(cd "$(dirname "$0")/../.." && pwd)

case $(ssh "$host" uname -m) in
    x86_64) arch=amd64 ;;
    aarch64) arch=arm64 ;;
    *) echo "unsupported architecture" >&2; exit 1 ;;
esac
from="$root/target/linux/$arch"
[ -x "$from/peddlerd" ] || { echo "run tools/linux/build.sh $arch first" >&2; exit 1; }

there=$(ssh "$host" mktemp -d)
scp -q "$from/peddlerd" "$from/peddlerctl" "$from/install.sh" "$from/peddlerd.service" \
    "$from/peddlerd.conf" "$host:$there/"
# Each argument is quoted for the far shell.
quoted=""
for argument in "$@"; do
    quoted="$quoted '$(printf '%s' "$argument" | sed "s/'/'\\\\''/g")'"
done
ssh "$host" "sh $there/install.sh $quoted; status=\$?; rm -rf $there; exit \$status"
