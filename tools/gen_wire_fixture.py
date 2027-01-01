#!/usr/bin/env python3
"""Generate test/fixtures/wire_permit.json: wire-key transports of the SAME
public TEST authority key as test/fixtures/e2e_permit.json (seed 0x11*32).

Uses the vendored upstream encoder (vendor-verity/bench/mldsa/tx/wire.py,
ZKNOX_mldsa_wire format, ADR-019) and cross-checks every variant with its
independent expander: expand(encode(pk)) must reproduce the e2e blob.

Variants (ML-DSA-65, k=6, l=5, 30 matrix polynomials):
  t23b0    explicit 23-bit fields everywhere, no SHAKE128 derivation
  t10b0    10-bit FIPS t1 (transformed on-chain), explicit matrix
  t10b16   10-bit t1 + 16 SHAKE128 blocks of matrix derivation
           (upstream's optimum under the EIP-7976 64-gas/byte floor)
  t10whole 10-bit t1 + whole matrix derived from rho (smallest calldata,
           most execution)

Run from repo root: python3 tools/gen_wire_fixture.py [--force]
"""
import json
import subprocess
import sys
from pathlib import Path

# Pass 44: explicit checks, never assert statements -- `python3 -O`
# strips them, which silently removed every length/expander guard
# below and still overwrote the pinned fixture. Regeneration must also
# be byte-identical (same rule gen_e2e_vector got in pass 37; this file
# was missed): a difference means encoder/fixture drift, re-pin only
# with --force.
def check(cond, msg):
    if not cond:
        raise SystemExit(f"gen_wire_fixture: {msg}")


def hex_bytes(value, field, nbytes):
    check(isinstance(value, str) and value.startswith("0x")
          and len(value) == 2 + 2 * nbytes,
          f"{field} is not {nbytes} bytes of 0x hex")
    try:
        return bytes.fromhex(value[2:])
    except ValueError:
        raise SystemExit(f"gen_wire_fixture: {field} is not hex")


check(sys.argv[1:] in ([], ["--force"]),
      "usage: python3 tools/gen_wire_fixture.py [--force]")
FORCE = sys.argv[1:] == ["--force"]

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vendor-verity/bench/mldsa/tx"))
import wire  # noqa: E402

# FIPS public key for the public test seed, via the vendored JS keygen.
js = (
    "import {keygen, bytesToHex} from './vendor-verity/js/mldsa65.js';"
    "const {publicKey} = keygen(new Uint8Array(32).fill(0x11));"
    "console.log(bytesToHex(publicKey));"
)
pk_hex = subprocess.run(
    ["node", "--input-type=module", "-e", js],
    cwd=ROOT, capture_output=True, text=True, check=True, timeout=60,
).stdout.strip()
pk = hex_bytes(pk_hex, "keygen publicKey", 1952)

e2e = json.loads((ROOT / "test/fixtures/e2e_permit.json").read_text())
check(isinstance(e2e, dict), "e2e_permit.json must be a JSON object")
blob = hex_bytes(e2e.get("blob"), "e2e.blob", 38112)
for field, nbytes in (("authorityPkHash", 32), ("digest", 32),
                      ("signature", 3309)):
    hex_bytes(e2e.get(field), f"e2e.{field}", nbytes)

variants = {
    "t23b0": wire.encode(65, pk, blob, blocks={}, mode=0),
    "t10b0": wire.encode(65, pk, blob, blocks={}, mode=wire.FIPS_T1),
    "t10b16": wire.encode(65, pk, blob, blocks=wire.plan(65, pk, 16), mode=wire.FIPS_T1),
    "t10whole": wire.encode(
        65, pk, blob, blocks={f: 255 for f in range(30)}, mode=wire.FIPS_T1
    ),
}
for name, w in variants.items():
    check(wire.expand(65, w) == blob,
          f"{name}: independent expander disagrees")
    print(name, len(w), "bytes; expand() == e2e blob OK")

fixture = {
    "warning": "TEST VECTOR ONLY - wire transports of the public fixed-seed e2e key",
    "authorityPkHash": e2e["authorityPkHash"],
    "digest": e2e["digest"],
    "signature": e2e["signature"],
    "names": list(variants),
    "wires": ["0x" + w.hex() for w in variants.values()],
}
out = ROOT / "test/fixtures/wire_permit.json"
rendered = json.dumps(fixture, indent=2) + "\n"
check(not out.is_symlink(),
      "test/fixtures/wire_permit.json is a symlink; refusing to write through it")
if out.exists() and out.read_text() != rendered and not FORCE:
    raise SystemExit(
        "gen_wire_fixture: regenerated fixture differs from the pinned "
        "test/fixtures/wire_permit.json; refusing to re-pin silently "
        "(inspect the drift, then --force)")
out.write_text(rendered)
print("wrote", out)
