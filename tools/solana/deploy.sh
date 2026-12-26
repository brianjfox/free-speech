#!/bin/sh
# Deploys the payment program to a Solana test cluster and makes a test
# token to pay with, then records both in params/<cluster>.json.
#
#   tools/solana/deploy.sh [devnet|<name> <url>]
#
# The program is built without its trial instruction and deployed final,
# so that it cannot be changed afterward: clients are to refuse a program
# that can be. Each run therefore deploys at a new address, with a new
# token. The program is UNREVIEWED. Nothing of value belongs in it.
#
# The token is made as the real one is planned: nine decimals, a fixed
# supply of one billion, and no authority left to mint more or to freeze.
# The whole supply goes to the deployer's own token account.
#
# Needs the Solana tools, and a deployer key holding about 1 SOL of the
# cluster's. The key is FSP_DEPLOYER, or by default
# ~/.config/solana/free-speech-devnet.json. It is never the tools'
# default key, and this script does not change their configuration.
set -eu

cluster=${1:-devnet}
case $cluster in
    devnet) url=https://api.devnet.solana.com ;;
    mainnet*) echo "not this program, not yet" >&2; exit 1 ;;
    *) url=${2:?give the cluster a name and a URL} ;;
esac
root=$(cd "$(dirname "$0")/../.." && pwd)
key=${FSP_DEPLOYER:-$HOME/.config/solana/free-speech-devnet.json}
out=$root/programs/payment/target/$cluster
[ -f "$key" ] || { echo "no deployer key at $key" >&2; exit 1; }
deployer=$(solana address -k "$key")
echo "deployer $deployer holds $(solana balance -k "$key" --url "$url")"

mkdir -p "$out"
cargo build-sbf --manifest-path "$root/programs/payment/program/Cargo.toml" \
    --no-default-features --features bpf-entrypoint --sbf-out-dir "$out" > "$out/build.log" 2>&1 \
    || { tail -20 "$out/build.log" >&2; exit 1; }

# A new address each time. The key is needed only to deploy.
program_key=$out/program-$(date +%Y%m%d%H%M%S).json
solana-keygen new --no-bip39-passphrase --silent -o "$program_key" > /dev/null
program=$(solana address -k "$program_key")
solana program deploy --url "$url" -k "$key" --program-id "$program_key" --final \
    "$out/fsp_payment.so"

token() { spl-token --url "$url" --fee-payer "$key" "$@"; }
mint=$(token create-token --decimals 9 --mint-authority "$key" | sed -n 's/^Address: *//p')
[ -n "$mint" ] || { echo "the token was not made" >&2; exit 1; }
purse=$(token create-account "$mint" --owner "$deployer" | sed -n 's/^Creating account *//p')
token mint "$mint" 1000000000 "$purse" --mint-authority "$key" > /dev/null
token authorize "$mint" mint --disable --authority "$key" > /dev/null

mkdir -p "$root/params"
cat > "$root/params/$cluster.json" <<END
{
  "cluster": "$cluster",
  "rpc": "$url",
  "program": "$program",
  "mint": "$mint",
  "decimals": 9,
  "supply": 1000000000,
  "deployed": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "note": "Unreviewed test deployment. Final: it cannot be upgraded, and a new deployment has a new address."
}
END
echo "program $program"
echo "token   $mint (all of it in $purse, owned by $deployer)"
echo "wrote   params/$cluster.json"
