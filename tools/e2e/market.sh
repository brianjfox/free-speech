#!/bin/sh
# End-to-end test of a client that chooses its chain from a test Market,
# in containers on one machine.
#
#   client 172.30.79.30   speech with a TUN device, given one server's
#                         contact record and the Market's description
#   s1..s6 172.30.79.21-26  peddlerd, each with a place in the Market.
#                         s1 and s2 only relay. s3 to s6 are open proxies
#   site   172.30.79.10   a TLS web site, known to the proxies as site.test
#
# The Market is made in one step by `peddlerd test-market`, which gives
# every server its Medallion and its signed routing table. (Servers that
# do that for themselves are tested by joining.sh.) Everything after it
# is real: the servers
# keep links to the neighbors their tables list, the client navigates
# from s1 to two random points, checking every Medallion and table, has
# the three servers link up from descriptions it carries between them,
# and sends its traffic through.
#
# Needs Docker. Prints one line per check and exits nonzero if any fails.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
net=fsp-market
volume=fsp-market-places
image=fsp-e2e
subnet=172.30.79
failures=0
servers="1 2 3 4 5 6"

cleanup() {
    for n in $servers; do docker rm -f fsp-market-s$n > /dev/null 2>&1 || true; done
    docker rm -f fsp-market-client fsp-market-site fsp-market-make > /dev/null 2>&1 || true
    docker network rm $net > /dev/null 2>&1 || true
    docker volume rm $volume > /dev/null 2>&1 || true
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
client() { docker exec fsp-market-client "$@"; }
same() { [ "$1" = "$2" ]; }
status() { docker exec "fsp-market-s$1" peddlerctl --control /run/control.sock status; }
megabytes() { # megabytes <server>: in and out together
    status "$1" | sed -n 's/^  carried *\([0-9]*\)\.[0-9] MB in, \([0-9]*\)\..*/\1 \2/p' | awk '{ print $1 + $2 }'
}
made() { status "$1" | sed -n 's/.*; \([0-9]*\) links made for customers/\1/p'; }
seen_ip() { client curl -sk --max-time 20 https://site.test/ip || true; }
connected() { client speech --state /state status | grep -q ': connected'; }
await() { # await <seconds> <command>...
    limit=$1
    shift
    while [ "$limit" -gt 0 ]; do
        if "$@" > /dev/null 2>&1; then return 0; fi
        sleep 1
        limit=$((limit - 1))
    done
    return 1
}
start_client() {
    docker rm -f fsp-market-client > /dev/null 2>&1 || true
    docker run -d --name fsp-market-client --network $net --ip $subnet.30 \
        --cap-add NET_ADMIN --device /dev/net/tun -v $volume:/market:ro $image \
        sh -c 'exec speech run --tun --tun-name fsp0 --state /state \
            --server "$(cat /market/s1/contact)" --market /market/market.json' > /dev/null
    await 30 connected || true
    client sh -c 'echo "nameserver 198.18.0.1" > /etc/resolv.conf'
}

echo "building..."
case $(docker version --format '{{.Server.Arch}}') in
    arm64 | aarch64) arch=arm64 ;;
    *) arch=amd64 ;;
esac
"$root/tools/linux/build.sh" $arch > /dev/null 2>&1 || { echo "the build failed: run tools/linux/build.sh $arch"; exit 1; }
cp "$root/tools/e2e/site.py" "$root/target/linux/$arch/"
docker build -q -f "$root/tools/e2e/Containerfile" -t $image "$root/target/linux/$arch" > /dev/null 2>&1
docker network create --subnet $subnet.0/24 $net > /dev/null
docker volume create $volume > /dev/null

docker run -d --name fsp-market-site --network $net --ip $subnet.10 --network-alias site.test \
    $image python3 /usr/local/bin/site.py > /dev/null

members=""
for n in $servers; do members="$members s$n=$subnet.2$n:47600"; done
docker run --rm --name fsp-market-make -v $volume:/market $image \
    peddlerd test-market --out /market $members | sed -n '1,6p'

for n in $servers; do
    roles="--open-proxy --allow-private"
    case $n in 1 | 2) roles="" ;; esac
    docker run -d --name fsp-market-s$n --network $net --ip $subnet.2$n -v $volume:/market $image \
        peddlerd run --listen $subnet.2$n:47600 --state /market/s$n --control /run/control.sock \
        --market /market/s$n/place.json $roles > /dev/null
done

linked() {
    for n in $servers; do
        status $n | grep -Eq 'links kept +([0-9]+) of \1 peers' || return 1
    done
}
check "every server holds a link to each neighbor its table lists" await 30 linked

start_client
state=$(client speech --state /state status)
says() { printf '%s\n' "$state" | grep -Eq "$1"; }
check "the client built a chain through the Market" says ': connected'
check "and shows the three servers on it" says 'chain +[0-9a-f]+ > [0-9a-f]+ > [0-9a-f]+'

exit_ip=$(seen_ip)
exit_n=${exit_ip##*.2}
check "the site sees one of the proxies, not the client or the server it named (saw $exit_ip)" \
    sh -c "case '$exit_ip' in $subnet.23 | $subnet.24 | $subnet.25 | $subnet.26) true ;; *) false ;; esac"

size=20000000
want=$(docker exec fsp-market-site python3 -c "
import hashlib
block = bytes((i * 7) % 253 for i in range(253 * 64))
print(hashlib.sha256((block * ($size // len(block) + 1))[:$size]).hexdigest())")
start=$(date +%s)
got=$(client sh -c "curl -sk --max-time 120 https://site.test/blob/$size | sha256sum | cut -d' ' -f1" || true)
took=$(( $(date +%s) - start ))
check "a 20 MB download arrives intact (${took} s)" same "$got" "$want"

up=$(client sh -c "head -c 20000000 /dev/urandom > /tmp/up; sha256sum /tmp/up | cut -d' ' -f1")
answer=$(client curl -sk --max-time 120 --data-binary @/tmp/up -H 'Expect:' https://site.test/count || true)
check "a 20 MB upload arrives intact" same "$answer" "20000000 $up"

# Who carried it. The server named, one in the middle, and the proxy the
# site saw, and nobody else.
busy=""
for n in $servers; do
    [ "$(megabytes $n)" -ge 38 ] && busy="$busy $n"
done
count=$(echo $busy | wc -w | tr -d ' ')
check "three servers carried the traffic and three did not (carried:$busy)" same "$count" 3
check "the first is the server the client named" sh -c "case '$busy' in ' 1 '*) true ;; *) false ;; esac"
check "one is the proxy the site saw" sh -c "case '$busy ' in *' $exit_n '*) true ;; *) false ;; esac"
relay=$(echo $busy | tr ' ' '\n' | grep -v -e "^1\$" -e "^$exit_n\$" | head -1)
check "the server named made a link for this customer, and so did the one in the middle" \
    sh -c "[ \"$(made 1)\" = 1 ] && [ \"$(made $relay)\" = 1 ]"

# Other customers get other chains. Each start chooses again.
exits="$exit_ip"
# Which proxy a random point leads to depends on how the six addresses
# fell on the ring, so one may get most of the sessions.
distinct=1
for round in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15; do
    start_client
    exits="$exits $(seen_ip)"
    distinct=$(echo $exits | tr ' ' '\n' | sort -u | grep -c "$subnet.2")
    [ "$distinct" -ge 2 ] && [ "$round" -ge 4 ] && break
done
check "later sessions left by other proxies ($distinct in all: $(echo $exits | sed "s/$subnet\.//g"))" \
    sh -c "[ $distinct -ge 2 ]"

# A server on the chain dies. The client finds out, and builds another
# chain around it.
exit_ip=$(seen_ip)
docker stop -t 1 fsp-market-s${exit_ip##*.2} > /dev/null
check "with its proxy gone, a fetch fails instead of going around" \
    sh -c "! docker exec fsp-market-client curl -sk --max-time 8 https://site.test/ip"
recovered() {
    other=$(seen_ip)
    case "$other" in "$exit_ip" | "") return 1 ;; $subnet.2*) return 0 ;; *) return 1 ;; esac
}
start=$(date +%s)
check "and the client builds a new chain that leaves by another proxy" await 180 recovered
echo "      ($(( $(date +%s) - start )) s to recover)"

echo
client speech --state /state status
if [ $failures -ne 0 ]; then
    echo
    echo "--- client"; docker logs fsp-market-client 2>&1 | tail -8
    for n in $servers; do
        echo "--- s$n"; status $n 2>&1 | head -12; docker logs fsp-market-s$n 2>&1 | grep -Ev "^[0-9a-f]{300}" | tail -3
    done
    echo "$failures check(s) failed"
    exit 1
fi
echo "all checks passed"
