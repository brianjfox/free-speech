#!/bin/sh
# End-to-end test of the packet tunnel, in containers on one machine.
#
#   client 172.30.77.30   speech with a TUN device; its resolver is the tunnel
#   server 172.30.77.20   peddlerd, an open proxy
#   site   172.30.77.10   a TLS web site, known to the server as site.test
#
# Programs in the client container are not told about any proxy. They
# look up a name and connect, as on a machine with a VPN turned on. The
# test checks that what they get came through the server.
#
# Needs Docker. Prints one line per check and exits nonzero if any fails.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
net=fsp-e2e
image=fsp-e2e
subnet=172.30.77
failures=0

cleanup() {
    docker rm -f fsp-e2e-client fsp-e2e-server fsp-e2e-site > /dev/null 2>&1 || true
    docker network rm $net > /dev/null 2>&1 || true
}
trap cleanup EXIT
cleanup

check() { # check <description> <command>...
    description=$1
    shift
    if "$@" > /dev/null 2>&1; then
        echo "ok    $description"
    else
        echo "FAIL  $description"
        failures=$((failures + 1))
    fi
}
client() { docker exec fsp-e2e-client "$@"; }
same() { [ "$1" = "$2" ]; }

echo "building..."
case $(docker version --format '{{.Server.Arch}}') in
    arm64 | aarch64) arch=arm64 ;;
    *) arch=amd64 ;;
esac
"$root/tools/linux/build.sh" $arch > /dev/null 2>&1 || { echo "the build failed: run tools/linux/build.sh $arch"; exit 1; }
cp "$root/tools/e2e/site.py" "$root/target/linux/$arch/"
docker build -q -f "$root/tools/e2e/Containerfile" -t $image "$root/target/linux/$arch" > /dev/null 2>&1
docker network create --subnet $subnet.0/24 $net > /dev/null

docker run -d --name fsp-e2e-site --network $net --ip $subnet.10 --network-alias site.test \
    $image python3 /usr/local/bin/site.py > /dev/null
docker run -d --name fsp-e2e-server --network $net --ip $subnet.20 $image \
    peddlerd run --listen $subnet.20:47600 --state /state --open-proxy --allow-private > /dev/null
sleep 2
record=$(docker exec fsp-e2e-server peddlerctl --control /state/control.sock contact | tail -1)

docker run -d --name fsp-e2e-client --network $net --ip $subnet.30 \
    --cap-add NET_ADMIN --device /dev/net/tun $image \
    speech run --tun-all --tun-name fsp0 --state /state --server "$record" > /dev/null
sleep 3
# From here on, every name the client looks up is answered by the tunnel.
client sh -c 'echo "nameserver 198.18.0.1" > /etc/resolv.conf'

check "the client is connected to the server" \
    sh -c "docker exec fsp-e2e-client speech --state /state status | grep -q ': connected'"

address=$(client getent ahostsv4 site.test | awk 'NR==1{print $1}')
check "a name resolves to a synthetic address ($address)" \
    sh -c "echo $address | grep -q '^198\.19\.'"
check "that address is routed into the tunnel" \
    sh -c "docker exec fsp-e2e-client ip route get $address | grep -q 'dev fsp0'"

seen=$(client curl -sk --max-time 20 https://site.test/ip || true)
check "the site sees the server's address, not the client's (saw $seen)" same "$seen" "$subnet.20"

size=20000000
want=$(docker exec fsp-e2e-site python3 -c "
import hashlib, sys
sys.path.insert(0, '/usr/local/bin')
block = bytes((i * 7) % 253 for i in range(253 * 64))
print(hashlib.sha256((block * ($size // len(block) + 1))[:$size]).hexdigest())")
start=$(date +%s)
got=$(client sh -c "curl -sk --max-time 120 https://site.test/blob/$size | sha256sum | cut -d' ' -f1" || true)
took=$(( $(date +%s) - start ))
check "a 20 MB download arrives intact (${took} s)" same "$got" "$want"

up=$(client sh -c "head -c 20000000 /dev/urandom > /tmp/up; sha256sum /tmp/up | cut -d' ' -f1")
start=$(date +%s)
answer=$(client curl -sk --max-time 120 --data-binary @/tmp/up -H 'Expect:' https://site.test/count || true)
took=$(( $(date +%s) - start ))
check "a 20 MB upload arrives intact (${took} s)" same "$answer" "20000000 $up"

check "eight downloads at once all arrive intact" client sh -c "
    for i in 1 2 3 4 5 6 7 8; do
        (curl -sk --max-time 120 https://site.test/blob/2000000 | sha256sum > /tmp/par\$i) &
    done; wait
    [ \$(cat /tmp/par* | sort -u | wc -l) = 1 ] && [ \$(wc -c < /tmp/par1) -gt 60 ]"

# Plain HTTP is not carried: the connection is reset, quickly.
check "a connection that is not TLS is refused" \
    sh -c "! docker exec fsp-e2e-client curl -s --max-time 10 http://site.test/ip"
check "a name the server cannot find fails cleanly" \
    sh -c "! docker exec fsp-e2e-client curl -sk --max-time 20 https://no-such-host.test/"

# Everything into the tunnel, as a VPN that takes the default route does.
# The server stays reachable directly, being on the client's own network.
client ip route replace default dev fsp0
far=203.0.113.9
check "an address elsewhere is now routed into the tunnel" \
    sh -c "docker exec fsp-e2e-client ip route get $far | grep -q 'dev fsp0'"
seen=$(client curl -sk --max-time 20 --resolve site.test:443:$far https://site.test/ip || true)
check "a connection to an address is carried under its TLS name (saw $seen)" same "$seen" "$subnet.20"
check "a connection to an address with no name is refused" \
    sh -c "! docker exec fsp-e2e-client curl -sk --max-time 10 https://$far/ip"
check "a lookup sent to another resolver gets no answer" \
    sh -c "! docker exec fsp-e2e-client python3 -c \"
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
s.sendto(bytes.fromhex('123401000001000000000000047369746504746573740000010001'), ('$far', 53))
s.recv(512)\""

sleep 1
status=$(client speech --state /state status)
check "the tunnel counted what it refused" sh -c "echo '$status' | grep -q ' 1 not TLS'"
check "and what had no name" sh -c "echo '$status' | grep -q ' 1 without a name'"
carried=$(docker exec fsp-e2e-server peddlerctl --control /state/control.sock status | sed -n 's/.*carried *//p')
check "the server carried the traffic ($carried)" \
    sh -c "docker exec fsp-e2e-server peddlerctl --control /state/control.sock status | grep -Eq '[0-9]{2,}\.[0-9] MB out'"

# Without the server, nothing gets out another way.
docker stop -t 1 fsp-e2e-server > /dev/null
check "with the server gone, a fetch fails instead of going around" \
    sh -c "! docker exec fsp-e2e-client curl -sk --max-time 20 https://site.test/ip"

echo
echo "$status"
if [ $failures -ne 0 ]; then
    echo
    echo "--- client log"; docker logs fsp-e2e-client 2>&1 | tail -20
    echo "$failures check(s) failed"
    exit 1
fi
echo "all checks passed"
