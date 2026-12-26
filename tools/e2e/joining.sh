#!/bin/sh
# End-to-end test of servers that make a Market for themselves, with the
# programs as they are installed, on this machine.
#
#   validator  a Solana test validator, at a cluster's own pace of about
#              0.4 seconds a slot. The Market keeps time by it.
#   s1         peddlerd --found: founds the Market. Relays only.
#   s2..s4     peddlerd --join <s1's record>: open proxies.
#   client     speech --market-node: given s1's contact record and the
#              validator's address, and nothing else.
#   site       a web server on this machine.
#
# Nothing is made for the servers beforehand. Each makes its own
# Medallions against the hash of each cycle's first finalized block,
# finds the servers its routing table must list, and has them sign it.
# The parameters are the whitepaper's provisional ones: cycles of 150
# slots, about a minute. A server is admitted within a cycle or two, so
# the whole test takes some minutes.
#
# Needs the Solana tools on the PATH. Prints one line per check and exits
# nonzero if any fails.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d /tmp/fsp-join.XXXXXX)
rpc_port=18899
url=http://127.0.0.1:$rpc_port
site_port=18980
socks=127.0.0.1:18990
failures=0
pids=""

cleanup() {
    for pid in $pids; do kill "$pid" > /dev/null 2>&1 || true; done
    wait > /dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT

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
await() { # await <seconds> <command>...
    limit=$1
    shift
    waited=0
    until "$@" > /dev/null 2>&1; do
        waited=$((waited + 1))
        [ "$waited" -ge "$limit" ] && return 1
        sleep 1
    done
}
bin=$root/target/release
status() { "$bin/peddlerctl" --control "$work/s$1/control.sock" status; }
address() { status "$1" | sed -n 's/.*a member, at address \([0-9a-f]*\);.*/\1/p'; }
table() { status "$1" | sed -n 's/^  table  *//p' | tr ' ' '\n'; }
founded() { [ -n "$(address 1)" ]; }
# The servers named are a Market by themselves: each has a position, is
# listed by another, and no table lists an address that is not one of
# theirs. That is so only once every table has been remade and signed.
market_of() {
    addresses=""
    for n in "$@"; do
        a=$(address "$n")
        [ -n "$a" ] || return 1
        addresses="$addresses $a"
    done
    listed=$(for n in "$@"; do table "$n"; done | sort -u)
    for a in $listed; do
        case " $addresses " in *" $a "*) ;; *) return 1 ;; esac
    done
    for a in $addresses; do
        echo "$listed" | grep -qx "$a" || return 1
    done
}
connected() { "$bin/speech" --state "$work/client" status | grep -q ': connected'; }
fetch() { curl -s --max-time 60 -x "socks5h://$socks" "http://localhost:$site_port/file" | cksum; }
fetched() { [ "$(fetch)" = "$sum" ]; }

echo "building"
(cd "$root" && cargo build --release -q -p peddlerd -p peddlerctl -p speech)

echo "starting a validator"
solana-test-validator --ledger "$work/ledger" --reset --quiet \
    --bind-address 127.0.0.1 --rpc-port $rpc_port \
    --faucet-port 18900 --gossip-port 18001 > /dev/null 2>&1 &
pids="$pids $!"
slot() { solana slot --url $url; }
check "the validator is up" await 90 slot

mkdir "$work/site"
head -c 2000000 /dev/urandom > "$work/site/file"
sum=$(cksum < "$work/site/file")
(cd "$work/site" && exec python3 -m http.server $site_port --bind 127.0.0.1) > /dev/null 2>&1 &
pids="$pids $!"

serve() { # serve <n> <options>...
    n=$1
    shift
    "$bin/peddlerd" run --listen "127.0.0.1:1870$n" --state "$work/s$n" \
        --rpc $url --allow-private "$@" > "$work/s$n.record" 2> "$work/s$n.log" &
    pids="$pids $!"
    eval "pid$n=$!"
}

began=$(date +%s)
serve 1 --found
check "s1 founded a Market" await 120 founded
record=$(cat "$work/s1.record")

for n in 2 3 4; do serve $n --join "$record" --open-proxy; done
check "s2, s3, and s4 joined it" await 600 market_of 1 2 3 4
echo "      the Market of four formed in $(($(date +%s) - began)) seconds"
for n in 1 2 3 4; do echo "      s$n at $(address $n) lists $(table $n | tr '\n' ' ')"; done

"$bin/speech" run --socks $socks --state "$work/client" \
    --server "$record" --market-node $url > /dev/null 2> "$work/client.log" &
pids="$pids $!"
check "the client built a chain through the Market" await 120 connected
"$bin/speech" --state "$work/client" status | sed -n 's/^  chain  */      chain: /p'
check "a fetch through it came back whole" fetched

# A server stops without a word. The others drop it from their tables,
# and the client, whatever chain it had, is served again.
kill -9 "$pid4"
check "with s4 gone, the others list each other only" await 600 market_of 1 2 3
check "the client is still served" await 180 fetched

echo
if [ "$failures" -eq 0 ]; then
    echo "all checks passed"
else
    echo "$failures checks failed"
    for n in 1 2 3; do
        echo "--- s$n"
        status $n || true
    done
    tail -5 "$work/client.log" || true
    exit 1
fi
