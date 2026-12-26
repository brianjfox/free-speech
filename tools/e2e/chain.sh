#!/bin/sh
# End-to-end test of a chain of three servers, in containers on one
# machine.
#
#   client 172.30.78.30   speech with a TUN device, given the three
#                         servers' contact records in order
#   guard  172.30.78.21   peddlerd, relays only, keeps a link to relay
#   relay  172.30.78.22   peddlerd, relays only, keeps a link to proxy
#   proxy  172.30.78.23   peddlerd, an open proxy
#   site   172.30.78.10   a TLS web site, known to the proxy as site.test
#
# The client's packets go to the guard alone. The guard and the relay
# pass cells on without being able to read them, and only the proxy
# connects to the site. The test checks what each of them saw.
#
# The chain is named by hand. Choosing it at random from a Market of
# sellers, which is what makes a chain private, is not built.
#
# Needs Docker. Prints one line per check and exits nonzero if any fails.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
net=fsp-chain
image=fsp-e2e
subnet=172.30.78
failures=0
all="fsp-chain-client fsp-chain-guard fsp-chain-relay fsp-chain-proxy fsp-chain-site"

cleanup() {
    docker rm -f $all > /dev/null 2>&1 || true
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
client() { docker exec fsp-chain-client "$@"; }
same() { [ "$1" = "$2" ]; }
ctl() { docker exec "fsp-chain-$1" peddlerctl --control /state/control.sock "$2"; }
figure() { ctl "$1" status | sed -n "s/^  $2 *//p"; }

echo "building..."
case $(docker version --format '{{.Server.Arch}}') in
    arm64 | aarch64) arch=arm64 ;;
    *) arch=amd64 ;;
esac
"$root/tools/linux/build.sh" $arch > /dev/null 2>&1 || { echo "the build failed: run tools/linux/build.sh $arch"; exit 1; }
cp "$root/tools/e2e/site.py" "$root/target/linux/$arch/"
docker build -q -f "$root/tools/e2e/Containerfile" -t $image "$root/target/linux/$arch" > /dev/null 2>&1
docker network create --subnet $subnet.0/24 $net > /dev/null

docker run -d --name fsp-chain-site --network $net --ip $subnet.10 --network-alias site.test \
    $image python3 /usr/local/bin/site.py > /dev/null
# Last first: each server is told the contact record of the next.
docker run -d --name fsp-chain-proxy --network $net --ip $subnet.23 $image \
    peddlerd run --listen $subnet.23:47600 --state /state --open-proxy --allow-private > /dev/null
sleep 2
proxy=$(ctl proxy contact | tail -1)
docker run -d --name fsp-chain-relay --network $net --ip $subnet.22 $image \
    peddlerd run --listen $subnet.22:47600 --state /state --peer "$proxy" > /dev/null
sleep 2
relay=$(ctl relay contact | tail -1)
docker run -d --name fsp-chain-guard --network $net --ip $subnet.21 $image \
    peddlerd run --listen $subnet.21:47600 --state /state --peer "$relay" > /dev/null
sleep 2
guard=$(ctl guard contact | tail -1)

docker run -d --name fsp-chain-client --network $net --ip $subnet.30 \
    --cap-add NET_ADMIN --device /dev/net/tun $image \
    speech run --tun --tun-name fsp0 --state /state --server "$guard,$relay,$proxy" > /dev/null
sleep 4
client sh -c 'echo "nameserver 198.18.0.1" > /etc/resolv.conf'

status=$(client speech --state /state status)
check "the client is connected through the chain" sh -c "echo '$status' | grep -q ': connected'"
check "and says it is a chain of three" sh -c "echo '$status' | grep -q 'chain of 3 servers'"
check "the guard and the relay each hold their link to the next" \
    sh -c "[ \"$(ctl guard status | grep -c '1 of 1 peers')\" = 1 ] && [ \"$(ctl relay status | grep -c '1 of 1 peers')\" = 1 ]"

seen=$(client curl -sk --max-time 20 https://site.test/ip || true)
check "the site sees the proxy's address, not the client's or the guard's (saw $seen)" same "$seen" "$subnet.23"

size=20000000
want=$(docker exec fsp-chain-site python3 -c "
import hashlib
block = bytes((i * 7) % 253 for i in range(253 * 64))
print(hashlib.sha256((block * ($size // len(block) + 1))[:$size]).hexdigest())")
start=$(date +%s)
got=$(client sh -c "curl -sk --max-time 120 https://site.test/blob/$size | sha256sum | cut -d' ' -f1" || true)
took=$(( $(date +%s) - start ))
check "a 20 MB download arrives intact through three servers (${took} s)" same "$got" "$want"

up=$(client sh -c "head -c 20000000 /dev/urandom > /tmp/up; sha256sum /tmp/up | cut -d' ' -f1")
start=$(date +%s)
answer=$(client curl -sk --max-time 120 --data-binary @/tmp/up -H 'Expect:' https://site.test/count || true)
took=$(( $(date +%s) - start ))
check "a 20 MB upload arrives intact (${took} s)" same "$answer" "20000000 $up"

check "four downloads at once all arrive intact" client sh -c "
    for i in 1 2 3 4; do
        (curl -sk --max-time 120 https://site.test/blob/2000000 | sha256sum > /tmp/par\$i) &
    done; wait
    [ \$(cat /tmp/par* | sort -u | wc -l) = 1 ] && [ \$(wc -c < /tmp/par1) -gt 60 ]"

# What each server did. Only the proxy made connections. All three
# carried the traffic.
for name in guard relay proxy; do
    check "the $name carried the traffic ($(figure $name carried))" \
        sh -c "docker exec fsp-chain-$name peddlerctl --control /state/control.sock status | grep -Eq '[0-9]{2,}\.[0-9] MB out'"
done
check "the client's packets went to the guard only" \
    sh -c "[ \"$(figure relay customers | cut -d' ' -f1)\" = 1 ] && [ \"$(figure proxy customers | cut -d' ' -f1)\" = 1 ]"

# A chain is as strong as its weakest link: with the relay gone, nothing
# gets through, and nothing goes around.
docker stop -t 1 fsp-chain-relay > /dev/null
check "with the relay gone, a fetch fails instead of going around" \
    sh -c "! docker exec fsp-chain-client curl -sk --max-time 20 https://site.test/ip"

echo
echo "$status"
if [ $failures -ne 0 ]; then
    echo
    for name in client guard relay proxy; do
        echo "--- $name"; docker logs fsp-chain-$name 2>&1 | tail -8
    done
    echo "$failures check(s) failed"
    exit 1
fi
echo "all checks passed"
