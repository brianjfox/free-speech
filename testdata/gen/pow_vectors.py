#!/usr/bin/env python3
"""Generates testdata/vectors/medallion_pow.json.

This is a second implementation of the Medallion proof-of-work, written from
the description in core/fsp-pow and sharing no code with it. The Rust tests
check that the crate agrees with what this program writes.

Usage: python3 pow_vectors.py > ../../../testdata/vectors/medallion_pow.json

The construction is provisional. See docs/trials/equihash.md.
"""

import hashlib
import json
import re
import struct
import sys

PERSONALIZATION = b"FSP1/pow"


def seed(block_hash, public_key, signature):
    """Appendix C: seed = h(e_c || pk || sig)."""
    return hashlib.sha256(block_hash + public_key + signature).digest()


def hash_values(n, k, data, count):
    """The first `count` n-bit hash values of `data`, as integers."""
    per_hash = 512 // n
    size = n // 8
    person = PERSONALIZATION + struct.pack("<II", n, k)
    values = []
    block = 0
    while len(values) < count:
        h = hashlib.blake2b(digest_size=per_hash * size, person=person)
        h.update(data + struct.pack("<I", block))
        out = h.digest()
        for piece in range(per_hash):
            values.append(int.from_bytes(out[piece * size:(piece + 1) * size], "big"))
        block += 1
    return values[:count]


def hash_value(n, k, data, index):
    """The hash value of one index."""
    per_hash = 512 // n
    size = n // 8
    person = PERSONALIZATION + struct.pack("<II", n, k)
    h = hashlib.blake2b(digest_size=per_hash * size, person=person)
    h.update(data + struct.pack("<I", index // per_hash))
    piece = index % per_hash
    return int.from_bytes(h.digest()[piece * size:(piece + 1) * size], "big")


def solve(n, k, data):
    """Every solution, by Wagner's algorithm with whole index lists."""
    c = n // (k + 1)
    rows = [(v, (i,)) for i, v in enumerate(hash_values(n, k, data, 1 << (c + 1)))]
    for rnd in range(1, k + 1):
        last = rnd == k
        shift = 0 if last else n - rnd * c
        buckets = {}
        for row in rows:
            buckets.setdefault(row[0] >> shift, []).append(row)
        rows = []
        for group in buckets.values():
            for i in range(len(group)):
                for j in range(i + 1, len(group)):
                    (va, ia), (vb, ib) = group[i], group[j]
                    if set(ia) & set(ib):
                        continue
                    indices = ia + ib if ia[0] < ib[0] else ib + ia
                    rows.append((va ^ vb, indices))
    assert all(v == 0 for v, _ in rows)
    return sorted(set(indices for _, indices in rows))


def verify(n, k, data, indices):
    """The Equihash conditions, checked from the top of the tree down."""
    c = n // (k + 1)
    if len(indices) != 1 << k or len(set(indices)) != len(indices):
        return False
    if any(i >> (c + 1) for i in indices):
        return False

    def node(part, height):
        if height == 0:
            return hash_value(n, k, data, part[0])
        half = len(part) // 2
        if not part[0] < part[half]:
            return None
        left = node(part[:half], height - 1)
        right = node(part[half:], height - 1)
        if left is None or right is None:
            return None
        value = left ^ right
        if value >> (n - height * c):
            return None
        return value

    return node(list(indices), k) == 0


def pack(n, k, indices):
    """Indices of (n / (k + 1)) + 1 bits, most significant bit first."""
    bits = n // (k + 1) + 1
    text = "".join(format(i, "0%db" % bits) for i in indices)
    text += "0" * (-len(text) % 8)
    return int(text, 2).to_bytes(len(text) // 8, "big")


def case(name, n, k, number):
    block_hash = hashlib.sha256(b"block hash %d" % number).digest()
    public_key = hashlib.sha256(b"public key %d" % number).digest()
    signature = hashlib.sha512(b"signature %d" % number).digest()
    s = seed(block_hash, public_key, signature)
    nonce = 0
    empty = []
    while True:
        data = s + struct.pack("<I", nonce)
        solutions = solve(n, k, data)
        if solutions:
            break
        empty.append(nonce)
        nonce += 1
    for solution in solutions:
        assert verify(n, k, data, solution)
    first = solutions[0]
    assert not verify(n, k, data, first[1:] + first[:1])
    return {
        "name": name,
        "n": n,
        "k": k,
        "block_hash": block_hash.hex(),
        "public_key": public_key.hex(),
        "signature": signature.hex(),
        "seed": s.hex(),
        "nonce": nonce,
        "solutions_at_nonce": [list(solution) for solution in solutions],
        "solution": (struct.pack("<I", nonce) + pack(n, k, first)).hex(),
    }


def main():
    cases = [case("test parameters %d" % i, 48, 5, i) for i in range(12)]
    cases += [case("digit of 12 bits %d" % i, 72, 5, i) for i in range(2)]
    cases += [case("digit of 16 bits %d" % i, 96, 5, i) for i in range(2)]
    assert any(c["nonce"] > 0 for c in cases)
    assert any(len(c["solutions_at_nonce"]) > 1 for c in cases)
    doc = {
        "comment": "Generated by testdata/gen/pow_vectors.py. Do not edit.",
        "status": "Provisional. The personalization string, the nonce, and the "
                  "encoding are not in the whitepaper yet (docs/trials/equihash.md).",
        "personalization": PERSONALIZATION.decode(),
        "fields": "seed = SHA-256(block_hash || public_key || signature). The "
                  "signature fields are arbitrary bytes, not Ed25519 signatures. "
                  "nonce is the first, counting from zero, at which the seed has "
                  "a solution. solutions_at_nonce lists every solution there, in "
                  "increasing order. solution is the encoding of the first: the "
                  "nonce as a little-endian u32, then the packed indices.",
        "cases": cases,
    }
    text = json.dumps(doc, indent=1)
    # One list of indices per line.
    text = re.sub(
        r"\[\s+(\d[\d,\s]*?)\s+\]",
        lambda m: "[" + re.sub(r"\s+", " ", m.group(1)) + "]",
        text,
    )
    sys.stdout.write(text + "\n")


if __name__ == "__main__":
    main()
