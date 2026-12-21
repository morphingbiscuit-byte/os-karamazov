#!/usr/bin/env python3
"""Generate golden models, score vectors and reject cases for the Rust `.karamazovml` tests.

The Python trainer in daemon/karamazov-ml is the reference. Run from the repository root:

    python3 rust/tools/gen_golden.py

Output (checked in): rust/crates/karamazov-ml/tests/golden/{*.karamazovml,golden.txt}.
golden.txt is line based so the Rust tests need no parser dependency:

    model <file>
    vec <16 feature float32 bit patterns> <iforest score bits> <gbdt score bits>
    reject <name> <model file> <reseal 0|1> <offset:hexbytes,...> <sha256 hex written at 48..80, or ->

Floats are carried as hex IEEE-754 bit patterns, so NaN, infinities and -0.0 round trip exactly.
"""
from __future__ import annotations

import hashlib
import importlib.util
import math
import random
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "rust" / "crates" / "karamazov-ml" / "tests" / "golden"
TRAINER = ROOT / "daemon" / "karamazov-ml" / "train_karamazov_ml.py"

spec = importlib.util.spec_from_file_location("train_karamazov_ml", TRAINER)
T = importlib.util.module_from_spec(spec)
sys.modules["train_karamazov_ml"] = T
spec.loader.exec_module(T)

F32 = struct.Struct("<f")
U32 = struct.Struct("<I")


def bits(x: float) -> int:
    return U32.unpack(F32.pack(x))[0]


def from_bits(b: int) -> float:
    return F32.unpack(U32.pack(b))[0]


def next_after32(x: float, up: bool) -> float:
    b = bits(x)
    if x == 0.0:
        return from_bits(1) if up else -from_bits(1)
    if (x > 0) == up:
        return from_bits(b + 1)
    return from_bits(b - 1)


def reseal(raw: bytes) -> bytes:
    digest = hashlib.sha256(raw[:48] + raw[80:]).digest()
    return raw[:48] + digest + raw[80:]


def build_models() -> dict[str, bytes]:
    rng = random.Random(7)
    files, labels = T._generate_file_dataset(rng)
    flows = T._generate_baseline_flows(rng, count=256)
    models: dict[str, bytes] = {}

    def export(name: str, iforest: dict, gbdt: dict) -> None:
        path = OUT / f"{name}.karamazovml"
        T.export_karamazovml(iforest, gbdt, path)
        models[name] = path.read_bytes()

    T.build_factory_default(OUT / "factory.karamazovml")
    models["factory"] = (OUT / "factory.karamazovml").read_bytes()
    export(
        "single",
        T.fit_iforest(flows, num_trees=1, subsample_size=32, max_depth=3, seed=1),
        T.fit_gbdt(files, labels, num_trees=1, max_depth=1, learning_rate=0.5),
    )
    export(
        "max",
        T.fit_iforest(flows, num_trees=64, subsample_size=256, max_depth=8, seed=9),
        T.fit_gbdt(files, labels, num_trees=64, max_depth=5, learning_rate=0.1),
    )
    return models


def thresholds(raw: bytes) -> list[float]:
    out = set()
    count = (len(raw) - 80) // 16
    for i in range(count):
        o = 80 + i * 16
        f_idx = struct.unpack_from("<h", raw, o)[0]
        if f_idx >= 0:
            out.add(struct.unpack_from("<f", raw, o + 8)[0])
    return sorted(out)


def feature_vectors(raw: bytes, rng: random.Random) -> list[list[float]]:
    vecs: list[list[float]] = []
    for _ in range(120):
        vecs.append([from_bits(bits(rng.random())) for _ in range(16)])
    for _ in range(40):
        vecs.append([from_bits(bits(rng.uniform(-1e6, 1e6))) for _ in range(16)])
    vecs.append([0.0] * 16)
    vecs.append([-0.0] * 16)
    vecs.append([1.0] * 16)
    for special in (math.nan, math.inf, -math.inf, 3.4028234663852886e38, -3.4028234663852886e38, from_bits(1)):
        for pos in (0, 5, 15):
            v = [0.3] * 16
            v[pos] = special
            vecs.append(v)
    vecs.append([math.nan] * 16)
    # Boundary values: exactly on each split threshold and one float32 step either side.
    ths = thresholds(raw)
    for t in ths[:: max(1, len(ths) // 60)]:
        for cand in (t, next_after32(t, False), next_after32(t, True)):
            f = rng.randrange(16)
            v = [rng.random() for _ in range(16)]
            v[f] = cand
            vecs.append([from_bits(bits(x)) for x in v])
    return vecs


def score_bits(model: dict, vec: list[float]) -> tuple[int, int]:
    return bits(T.score_iforest(model, vec)), bits(T.score_gbdt(model, vec))


def find_leaf(raw: bytes, base: int, nodes: int) -> int:
    for i in range(nodes):
        if struct.unpack_from("<h", raw, base + i * 16)[0] == -1:
            return base + i * 16
    raise AssertionError("no leaf")


def find_internal_child(raw: bytes, base: int, nodes: int) -> int:
    # An internal node other than the root that is reachable (a child of the root's left subtree).
    root_left = struct.unpack_from("<h", raw, base + 2)[0]
    for _ in range(nodes):
        if struct.unpack_from("<h", raw, base + root_left * 16)[0] >= 0:
            return base + root_left * 16
        break
    raise AssertionError("no internal child")


def reject_cases(raw: bytes) -> list[tuple[str, bool, list[tuple[int, bytes]]]]:
    if_base = 80
    nh = struct.unpack_from("<I", raw, 16)[0]
    gb_base = 80 + nh * 511 * 16
    le16 = lambda v: struct.pack("<h", v)
    lef = lambda v: F32.pack(v)
    cases: list[tuple[str, bool, list[tuple[int, bytes]]]] = [
        ("flip_payload_bit_no_reseal", False, [(if_base + 9, b"\x55")]),
        ("flip_header_bit_no_reseal", False, [(32, b"\x00\x00\x80\x41")]),
        ("bad_magic", True, [(0, b"XGML")]),
        ("version_2", True, [(4, struct.pack("<I", 2))]),
        ("flags_1", True, [(8, struct.pack("<I", 1))]),
        ("features_17", True, [(12, struct.pack("<I", 17))]),
        ("iforest_trees_0", True, [(16, struct.pack("<I", 0))]),
        ("iforest_trees_65", True, [(16, struct.pack("<I", 65))]),
        ("iforest_nodes_510", True, [(20, struct.pack("<I", 510))]),
        ("gbdt_trees_0", True, [(24, struct.pack("<I", 0))]),
        ("gbdt_nodes_64", True, [(28, struct.pack("<I", 64))]),
        ("c_norm_zero", True, [(32, lef(0.0))]),
        ("c_norm_nan", True, [(32, struct.pack("<I", 0x7FC00000))]),
        ("base_score_inf", True, [(36, struct.pack("<I", 0x7F800000))]),
        ("payload_size_plus_16", True, [(40, struct.pack("<Q", struct.unpack_from("<Q", raw, 40)[0] + 16))]),
        ("reserved_nonzero", True, [(if_base + 16 + 6, b"\x01\x00")]),
        ("threshold_nan", True, [(if_base + 8, struct.pack("<I", 0x7FC00000))]),
        ("leaf_value_inf", True, [(find_leaf(raw, gb_base, 63) + 12, struct.pack("<I", 0x7F800000))]),
        ("iforest_negative_leaf", True, [(find_leaf(raw, if_base, 511) + 12, lef(-1.0))]),
        ("feature_16", True, [(if_base, le16(16))]),
        ("feature_minus_2", True, [(if_base, le16(-2))]),
        ("left_out_of_range", True, [(if_base + 2, le16(511))]),
        ("left_negative", True, [(if_base + 2, le16(-3))]),
        ("child_self_loop", True, [(if_base + 2, le16(0))]),
        ("children_equal", True, [(if_base + 4, raw[if_base + 2 : if_base + 4])]),
        ("cycle_to_root", True, [(find_internal_child(raw, if_base, 511) + 2, le16(0))]),
        ("gbdt_leaf_with_children", True, [(find_leaf(raw, gb_base, 63) + 2, le16(1))]),
    ]
    return cases


def apply(raw: bytes, patches: list[tuple[int, bytes]], do_reseal: bool) -> bytes:
    b = bytearray(raw)
    for off, data in patches:
        b[off : off + len(data)] = data
    return reseal(bytes(b)) if do_reseal else bytes(b)


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    models = build_models()
    lines: list[str] = []
    rng = random.Random(1234)
    for name, raw in models.items():
        model = T._verify_blob(raw)
        lines.append(f"model {name}.karamazovml")
        for vec in feature_vectors(raw, rng):
            f32 = [from_bits(bits(x)) for x in vec]
            ib, gb = score_bits(model, f32)
            lines.append("vec " + " ".join(f"{bits(x):08x}" for x in f32) + f" {ib:08x} {gb:08x}")
    # Reject cases use the max model so every region exists; Python must agree on each.
    raw = models["max"]
    for name, do_reseal, patches in reject_cases(raw):
        tampered = apply(raw, patches, do_reseal)
        try:
            T._verify_blob(tampered)
        except ValueError:
            pass
        else:
            raise SystemExit(f"python accepted reject case {name}")
        enc = ",".join(f"{o}:{d.hex()}" for o, d in patches)
        digest = tampered[48:80].hex() if do_reseal else "-"
        lines.append(f"reject {name} max.karamazovml {int(do_reseal)} {enc} {digest}")
    (OUT / "golden.txt").write_text("\n".join(lines) + "\n", encoding="ascii")
    print(f"wrote {len(lines)} lines; models: " + ", ".join(f"{k}={len(v)}B" for k, v in models.items()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
