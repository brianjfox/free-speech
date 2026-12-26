#!/bin/sh
# Installs or upgrades the Free Speech server on this Linux machine as a
# systemd service. Run as root, from a directory that holds the built
# programs `peddlerd` and `peddlerctl` beside this script, peddlerd.service
# and peddlerd.conf.
#
#   install.sh [<address:port> [<options for peddlerd>...]]
#
# With an address, the settings file is written from the arguments. With
# none, an existing settings file is kept, and a new one is installed for
# you to edit before the service is started.
set -eu

here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" -eq 0 ] || { echo "run as root" >&2; exit 1; }
for file in peddlerd peddlerctl peddlerd.service peddlerd.conf; do
    [ -f "$here/$file" ] || { echo "missing $here/$file" >&2; exit 1; }
done

if ! id peddler > /dev/null 2>&1; then
    useradd --system --user-group --home-dir /var/lib/peddlerd --shell /usr/sbin/nologin peddler
fi

install -m 0755 "$here/peddlerd" "$here/peddlerctl" /usr/local/bin/
install -m 0644 "$here/peddlerd.service" /etc/systemd/system/peddlerd.service
install -d -m 0755 /etc/peddlerd

configured=yes
if [ $# -ge 1 ]; then
    listen=$1
    shift
    {
        echo "# Written by install.sh. See peddlerd.conf in the source for what these mean."
        echo "LISTEN=$listen"
        echo "OPTIONS=$*"
    } > /etc/peddlerd/peddlerd.conf
elif [ ! -f /etc/peddlerd/peddlerd.conf ]; then
    install -m 0644 "$here/peddlerd.conf" /etc/peddlerd/peddlerd.conf
    configured=no
fi

# Let the server have the socket buffers it asks for. With the usual
# limit of 208 KiB, bursts from a fast customer overflow the buffer.
cat > /etc/sysctl.d/60-peddlerd.conf <<'SYSCTL'
# Free Speech server: the largest socket buffers a program may ask for.
net.core.rmem_max = 8388608
net.core.wmem_max = 8388608
SYSCTL
sysctl -q -p /etc/sysctl.d/60-peddlerd.conf

systemctl daemon-reload
if [ "$configured" = no ]; then
    echo "Edit /etc/peddlerd/peddlerd.conf, then: systemctl enable --now peddlerd"
    exit 0
fi

# The firewall, where this machine uses ufw. A firewall at the hosting
# provider must be opened by hand.
port=$(sed -n 's/^LISTEN=.*:\([0-9]*\)$/\1/p' /etc/peddlerd/peddlerd.conf)
if command -v ufw > /dev/null 2>&1 && ufw status | grep -q "Status: active"; then
    ufw allow "$port/udp" > /dev/null
    echo "ufw: allowed UDP port $port"
fi

systemctl enable peddlerd > /dev/null 2>&1
systemctl restart peddlerd
sleep 2
systemctl is-active --quiet peddlerd || { journalctl -u peddlerd -n 20 --no-pager >&2; exit 1; }
/usr/local/bin/peddlerctl status
echo
echo "Contact record (give it only to those who may use this server):"
/usr/local/bin/peddlerctl contact
