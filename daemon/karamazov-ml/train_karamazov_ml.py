#!/usr/bin/env python3
"""
Pure-stdlib trainer, serializer, verifier, and scorer for .karamazovml models.

Binary layout (little-endian, shared bit-for-bit with daemon/karamazov-ml/karamazov_ml.c):
  - Header (80 bytes):
      magic[4]            = b"AGML"
      version             = 1 (uint32)
      flags               = 0 (uint32)
      num_features        = 16 (uint32)
      iforest_num_trees   = 1..64 (uint32)
      iforest_max_nodes   = 511 (uint32)
      gbdt_num_trees      = 1..64 (uint32)
      gbdt_max_nodes      = 63 (uint32)
      iforest_c_norm      (float32 > 0)
      gbdt_base_score     (float32)
      payload_size        (uint64)
      sha256[32]          SHA-256 over header[0:48] + payload
  - Node (16 bytes):
      feature_idx         (int16: -1 for leaf, 0..15 for split)
      left_child          (int16: -1 or 0..max_nodes-1)
      right_child         (int16: -1 or 0..max_nodes-1)
      reserved            (uint16: 0)
      threshold           (float32)
      leaf_value          (float32)
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import math
import os
from pathlib import Path
import random
import struct
import sys
import tempfile
from typing import Iterable, Sequence

MAGIC = b"AGML"
VERSION = 1
FLAGS = 0
NUM_FEATURES = 16
MAX_TREES = 64
IFOREST_MAX_NODES = 511
IFOREST_MAX_DEPTH = 8
GBDT_MAX_NODES = 63
GBDT_MAX_DEPTH = 5
HEADER_SIZE = 80
NODE_SIZE = 16
MAX_FILE_BYTES = 2 * 1024 * 1024

HEADER_PREFIX_FMT = "<4sIIIIIIIffQ"
HEADER_PREFIX_STRUCT = struct.Struct(HEADER_PREFIX_FMT)
HEADER_STRUCT = struct.Struct("<4sIIIIIIIffQ32s")
FLOAT32 = struct.Struct("<f")
NODE_STRUCT = struct.Struct("<hhhHff")

FLOW_FEATURE_NAMES = (
    "pkt_rate_norm",
    "byte_rate_norm",
    "avg_pkt_size_norm",
    "payload_entropy",
    "upload_download_asym",
    "iat_cv",
    "syn_ratio",
    "rst_fin_ratio",
    "dst_port_novelty",
    "unique_dst_ports_norm",
    "unique_dst_ips_norm",
    "dns_qname_entropy",
    "dns_nxdomain_ratio",
    "tls_ja4_rare_score",
    "sni_host_mismatch",
    "ndpi_risk_norm",
)

FILE_FEATURE_NAMES = (
    "max_section_entropy",
    "overall_entropy",
    "suspicious_import_ratio",
    "writable_exec_sections",
    "packed_name_indicator",
    "overlay_ratio",
    "resource_entropy",
    "has_vba_macro",
    "pdf_active_actions",
    "mime_magic_mismatch",
    "script_obfuscation_score",
    "archive_depth_norm",
    "archive_ratio_norm",
    "pe_timestamp_anomaly",
    "import_table_sparsity",
    "tlsh_suspicious_prox",
)


def c_factor(n: int) -> float:
    """Average unsuccessful BST search path length c(n) for Isolation Forest."""
    if n <= 1:
        return 0.0
    if n == 2:
        return 1.0
    h = math.log(n - 1) + 0.5772156649
    return 2.0 * h - (2.0 * (n - 1) / float(n))


def _float32(value: float) -> float:
    """Round to the same precision used by the model file and C scorer."""
    try:
        result = FLOAT32.unpack(FLOAT32.pack(float(value)))[0]
    except (TypeError, OverflowError, struct.error) as exc:
        raise ValueError("Expected a finite float32 value") from exc
    if not math.isfinite(result):
        raise ValueError("Expected a finite float32 value")
    return result


def _validate_vectors(vectors: Sequence[Sequence[float]], name: str) -> list[list[float]]:
    if not vectors:
        raise ValueError(f"{name} must not be empty")
    cleaned: list[list[float]] = []
    for idx, vec in enumerate(vectors):
        if len(vec) != NUM_FEATURES:
            raise ValueError(f"{name}[{idx}] must have {NUM_FEATURES} features, got {len(vec)}")
        try:
            cleaned.append([_float32(val) for val in vec])
        except ValueError as exc:
            raise ValueError(f"{name}[{idx}] contains an invalid float32") from exc
    return cleaned


def fit_iforest(
    normal_vectors: Sequence[Sequence[float]],
    num_trees: int = 32,
    subsample_size: int = 64,
    max_depth: int = 8,
    seed: int = 42,
) -> dict:
    """Train a compact Isolation Forest on baseline normal flow vectors."""
    if not (1 <= num_trees <= MAX_TREES):
        raise ValueError(f"num_trees must be in 1..{MAX_TREES}")
    if not (1 <= max_depth <= IFOREST_MAX_DEPTH):
        raise ValueError(f"max_depth must be in 1..{IFOREST_MAX_DEPTH}")
    if subsample_size < 2:
        raise ValueError("subsample_size must be >= 2")

    data = _validate_vectors(normal_vectors, "normal_vectors")
    rng = random.Random(seed)
    c_norm = c_factor(subsample_size)
    if c_norm <= 0.0:
        c_norm = 1.0

    g_min = [min(v[j] for v in data) for j in range(NUM_FEATURES)]
    g_max = [max(v[j] for v in data) for j in range(NUM_FEATURES)]
    trees: list[list[list[float | int]]] = []

    for t in range(num_trees):
        if len(data) >= subsample_size:
            sub = rng.sample(data, subsample_size)  # NOSONAR (S2245) seeded RNG for reproducible training, not security
        else:
            sub = [rng.choice(data) for _ in range(subsample_size)]  # NOSONAR (S2245) seeded RNG for reproducible training, not security

        feats = list(range(NUM_FEATURES))
        rng.shuffle(feats)  # NOSONAR (S2245) seeded RNG for reproducible training, not security
        guard_feats = feats[: min(7, max_depth)]
        guard_order: list[tuple[int, int]] = []
        for k, f in enumerate(guard_feats):
            vals = [v[f] for v in sub]
            lo, hi = min(vals), max(vals)
            mean = sum(vals) / len(vals)
            std = math.sqrt(sum((x - mean) ** 2 for x in vals) / len(vals))
            margin = max(2.2 * std, 0.30 * (hi - lo), 0.08)
            can_low = not (g_min[f] >= 0.0 and (lo - margin) < 0.0)
            can_high = not (
                g_max[f] <= 1.0 and (hi + margin) > 1.0 and g_min[f] >= 0.0 and lo > 0.5
            )
            if can_low and can_high:
                side = 1 if (t + k) % 2 == 0 else 0
            elif can_high:
                side = 1
            elif can_low:
                side = 0
            else:
                side = 1 if (t + k) % 2 == 0 else 0
            guard_order.append((f, side))

        nodes: list[list[float | int]] = []

        def add_node() -> int:
            nodes.append([-1, -1, -1, 0, 0.0, 0.0])
            return len(nodes) - 1

        def build(cur_sub: list[list[float]], depth: int, order_idx: int) -> int:
            idx = add_node()
            n = len(cur_sub)
            if n <= 1 or depth >= max_depth:
                base = float(depth) + c_factor(n)
                nodes[idx][5] = max(base * 1.15, c_norm * 1.85)
                return idx

            if (
                depth < (max_depth - 1)
                and order_idx < len(guard_order)
                and (len(nodes) + 2) < IFOREST_MAX_NODES
            ):
                f, side = guard_order[order_idx]
                vals = [v[f] for v in cur_sub]
                lo, hi = min(vals), max(vals)
                mean = sum(vals) / n
                std = math.sqrt(sum((x - mean) ** 2 for x in vals) / n)
                margin = max(2.2 * std, 0.30 * (hi - lo), 0.08)
                thresh = _float32((hi + margin) if side == 1 else (lo - margin))
                nodes[idx][0] = f
                nodes[idx][4] = thresh
                outlier_leaf = add_node()
                nodes[outlier_leaf][5] = 0.5 + 0.25 * float(depth)
                if side == 1:
                    nodes[idx][1] = build(cur_sub, depth + 1, order_idx + 1)
                    nodes[idx][2] = outlier_leaf
                else:
                    nodes[idx][1] = outlier_leaf
                    nodes[idx][2] = build(cur_sub, depth + 1, order_idx + 1)
                return idx

            cand_feats = list(range(NUM_FEATURES))
            rng.shuffle(cand_feats)
            for f in cand_feats:
                vals = [v[f] for v in cur_sub]
                lo, hi = min(vals), max(vals)
                if (hi - lo) > 1e-6 and (len(nodes) + 2) < IFOREST_MAX_NODES:
                    thresh = _float32(rng.uniform(lo, hi))
                    lsub = [v for v in cur_sub if v[f] <= thresh]
                    rsub = [v for v in cur_sub if v[f] > thresh]
                    if lsub and rsub:
                        nodes[idx][0] = f
                        nodes[idx][4] = thresh
                        nodes[idx][1] = build(lsub, depth + 1, order_idx + 1)
                        nodes[idx][2] = build(rsub, depth + 1, order_idx + 1)
                        return idx

            base = float(depth) + c_factor(n)
            nodes[idx][5] = max(base * 1.15, c_norm * 1.85)
            return idx

        build(sub, 0, 0)
        trees.append(nodes)

    return {
        "num_trees": num_trees,
        "max_nodes": IFOREST_MAX_NODES,
        "c_norm": float(c_norm),
        "trees": trees,
    }


def _sigmoid(x: float) -> float:
    if x >= 40.0:
        return 1.0
    if x <= -40.0:
        return 0.0
    return 1.0 / (1.0 + math.exp(-x))


def fit_gbdt(
    train_vectors: Sequence[Sequence[float]],
    train_labels: Sequence[int],
    num_trees: int = 24,
    max_depth: int = 4,
    learning_rate: float = 0.25,
) -> dict:
    """Train a compact binary Gradient Boosted Decision Tree ensemble."""
    if not (1 <= num_trees <= MAX_TREES):
        raise ValueError(f"num_trees must be in 1..{MAX_TREES}")
    if not (1 <= max_depth <= GBDT_MAX_DEPTH):
        raise ValueError(f"max_depth must be in 1..{GBDT_MAX_DEPTH}")
    if not math.isfinite(learning_rate) or learning_rate <= 0.0:
        raise ValueError("learning_rate must be > 0")

    data = _validate_vectors(train_vectors, "train_vectors")
    if len(train_labels) != len(data):
        raise ValueError("train_labels length must match train_vectors length")

    if any(lbl not in (0, 1) for lbl in train_labels):
        raise ValueError("Training labels must be binary")
    labels = [int(lbl) for lbl in train_labels]
    n = len(data)
    pos = sum(labels)
    p0 = min(max(pos / float(n), 1e-4), 1.0 - 1e-4)
    base_score = _float32(math.log(p0 / (1.0 - p0)))
    logits = [base_score] * n
    reg_lambda = 1.0
    trees: list[list[list[float | int]]] = []

    for _ in range(num_trees):
        grads = []
        hess = []
        for i in range(n):
            p = _sigmoid(logits[i])
            grads.append(float(labels[i]) - p)
            hess.append(max(p * (1.0 - p), 1e-6))

        nodes: list[list[float | int]] = []

        def add_node() -> int:
            nodes.append([-1, -1, -1, 0, 0.0, 0.0])
            return len(nodes) - 1

        def build(idxs: list[int], depth: int) -> int:
            idx = add_node()
            sum_g = sum(grads[i] for i in idxs)
            sum_h = sum(hess[i] for i in idxs)
            leaf_val = max(-5.0, min(5.0, learning_rate * (sum_g / (sum_h + reg_lambda))))
            if depth >= max_depth or len(idxs) < 4 or (len(nodes) + 2) > GBDT_MAX_NODES:
                nodes[idx][5] = _float32(leaf_val)
                return idx

            best_gain = 1e-6
            best_f = -1
            best_t = 0.0
            best_l: list[int] = []
            best_r: list[int] = []
            parent_score = (sum_g * sum_g) / (sum_h + reg_lambda)

            for f in range(NUM_FEATURES):
                ordered = sorted(idxs, key=lambda i: data[i][f])
                lg = 0.0
                lh = 0.0
                for k in range(len(ordered) - 1):
                    ii = ordered[k]
                    lg += grads[ii]
                    lh += hess[ii]
                    v_cur = data[ii][f]
                    v_nxt = data[ordered[k + 1]][f]
                    if (v_nxt - v_cur) <= 1e-7:
                        continue
                    rg = sum_g - lg
                    rh = sum_h - lh
                    gain = (
                        (lg * lg) / (lh + reg_lambda)
                        + (rg * rg) / (rh + reg_lambda)
                        - parent_score
                    )
                    if gain > best_gain:
                        best_gain = gain
                        best_f = f
                        # A rounded midpoint must still keep v_nxt on the right.
                        midpoint = _float32(0.5 * (v_cur + v_nxt))
                        best_t = midpoint if midpoint < v_nxt else v_cur
                        best_l = ordered[: k + 1]
                        best_r = ordered[k + 1 :]

            if best_f < 0:
                nodes[idx][5] = _float32(leaf_val)
                return idx

            nodes[idx][0] = best_f
            nodes[idx][4] = best_t
            nodes[idx][1] = build(best_l, depth + 1)
            nodes[idx][2] = build(best_r, depth + 1)
            return idx

        build(list(range(n)), 0)
        trees.append(nodes)

        for i in range(n):
            cur = 0
            row = data[i]
            while int(nodes[cur][0]) >= 0:
                f = int(nodes[cur][0])
                cur = int(nodes[cur][1]) if row[f] <= float(nodes[cur][4]) else int(nodes[cur][2])
            logits[i] += float(nodes[cur][5])

    return {
        "num_trees": num_trees,
        "max_nodes": GBDT_MAX_NODES,
        "base_score": float(base_score),
        "trees": trees,
    }


def _pack_tree_nodes(tree: Sequence[Sequence[float | int]], max_nodes: int) -> bytes:
    if len(tree) == 0 or len(tree) > max_nodes:
        raise ValueError(f"Tree node count {len(tree)} out of bounds 1..{max_nodes}")
    chunks = bytearray()
    for node in tree:
        f_idx, lc, rc, res, thresh, leaf_val = node
        chunks.extend(
            NODE_STRUCT.pack(
                int(f_idx),
                int(lc),
                int(rc),
                int(res),
                float(thresh),
                float(leaf_val),
            )
        )
    pad_node = NODE_STRUCT.pack(-1, -1, -1, 0, 0.0, 0.0)
    for _ in range(max_nodes - len(tree)):
        chunks.extend(pad_node)
    return bytes(chunks)


def share_with_folder_group(fd: int, folder: Path) -> None:
    """Let the group that owns the folder read a new file, so root can write for the engine."""
    try:
        gid = os.stat(folder).st_gid
        if gid != os.getegid():
            os.fchown(fd, -1, gid)
            os.fchmod(fd, 0o640)
    except OSError:
        pass


def _atomic_write_bytes(output_path: str | Path, payload: bytes) -> Path:
    dest = Path(output_path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.tmp.", dir=str(dest.parent))
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            share_with_folder_group(fh.fileno(), dest.parent)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, dest)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise
    return dest


def export_karamazovml(iforest: dict, gbdt: dict, output_path: str | Path) -> Path:
    """Serialize iForest + GBDT models into signed .karamazovml binary format."""
    if_trees = iforest["trees"]
    gb_trees = gbdt["trees"]
    if_num = len(if_trees)
    gb_num = len(gb_trees)
    if not (1 <= if_num <= MAX_TREES):
        raise ValueError("Invalid iforest tree count")
    if not (1 <= gb_num <= MAX_TREES):
        raise ValueError("Invalid gbdt tree count")

    c_norm = float(iforest["c_norm"])
    if not math.isfinite(c_norm) or c_norm <= 0.0:
        raise ValueError("iforest c_norm must be finite and > 0")
    base_score = float(gbdt["base_score"])
    if not math.isfinite(base_score):
        raise ValueError("gbdt base_score must be finite")

    payload = bytearray()
    for tr in if_trees:
        payload.extend(_pack_tree_nodes(tr, IFOREST_MAX_NODES))
    for tr in gb_trees:
        payload.extend(_pack_tree_nodes(tr, GBDT_MAX_NODES))

    header_prefix = HEADER_PREFIX_STRUCT.pack(
        MAGIC,
        VERSION,
        FLAGS,
        NUM_FEATURES,
        if_num,
        IFOREST_MAX_NODES,
        gb_num,
        GBDT_MAX_NODES,
        c_norm,
        base_score,
        len(payload),
    )
    digest = hashlib.sha256(header_prefix + bytes(payload)).digest()
    full_blob = header_prefix + digest + bytes(payload)
    if len(full_blob) > MAX_FILE_BYTES:
        raise ValueError("Serialized .karamazovml exceeds 2 MiB safety cap")

    _verify_blob(full_blob)
    return _atomic_write_bytes(output_path, full_blob)


def _validate_tree(nodes: list[tuple[int, int, int, int, float, float]], max_nodes: int, max_depth: int, *, iforest: bool = False) -> None:
    for idx, (f_idx, lc, rc, res, thresh, leaf_val) in enumerate(nodes):
        if res != 0:
            raise ValueError(f"Non-zero reserved field at node {idx}")
        if not (math.isfinite(thresh) and math.isfinite(leaf_val)):
            raise ValueError(f"Non-finite float at node {idx}")
        if f_idx == -1:
            if iforest and leaf_val < 0.0:
                raise ValueError("Negative iForest path length")
            if lc != -1 or rc != -1:
                raise ValueError(f"Leaf node {idx} has children")
        else:
            if not (0 <= f_idx < NUM_FEATURES):
                raise ValueError(f"Invalid feature_idx {f_idx} at node {idx}")
            if not (0 <= lc < max_nodes) or not (0 <= rc < max_nodes):
                raise ValueError(f"Child index out of range at node {idx}")
            if lc == idx or rc == idx or lc == rc:
                raise ValueError(f"Invalid child loop at node {idx}")

    # Iterative 3-color DFS from root 0 to verify strict acyclic tree within max_depth.
    color = [0] * max_nodes
    stack: list[list[int]] = [[0, 0, 0]]
    color[0] = 1
    while stack:
        top = stack[-1]
        u, d, step = top[0], top[1], top[2]
        f_idx, lc, rc, _, _, _ = nodes[u]
        if f_idx < 0:
            color[u] = 2
            stack.pop()
            continue
        if d >= max_depth:
            raise ValueError(f"Tree depth exceeds max_depth={max_depth}")
        if step == 0:
            top[2] = 1
            if color[lc] != 0:
                raise ValueError("Cycle or shared node detected in tree")
            color[lc] = 1
            stack.append([lc, d + 1, 0])
        elif step == 1:
            top[2] = 2
            if color[rc] != 0:
                raise ValueError("Cycle or shared node detected in tree")
            color[rc] = 1
            stack.append([rc, d + 1, 0])
        else:
            color[u] = 2
            stack.pop()


def load_and_verify_karamazovml(path: str | Path) -> dict:
    """Load and verify .karamazovml header, bounds, tree topology, and SHA-256 digest."""
    return read_verified_model(path)[0]


def read_verified_model(path: str | Path) -> tuple[dict, bytes]:
    """Keep the exact verified bytes for promotion and rollback."""
    file_path = Path(path)
    if not file_path.is_file():
        raise ValueError(f"Model file not found: {file_path}")
    with file_path.open("rb") as fh:
        raw = fh.read(MAX_FILE_BYTES + 1)
    return _verify_blob(raw), raw


def _verify_blob(raw: bytes) -> dict:
    if len(raw) < HEADER_SIZE or len(raw) > MAX_FILE_BYTES:
        raise ValueError(f"Invalid .karamazovml buffer length: {len(raw)}")

    (
        magic,
        version,
        flags,
        num_features,
        if_num,
        if_max_nodes,
        gb_num,
        gb_max_nodes,
        c_norm,
        base_score,
        payload_size,
        sha256_bytes,
    ) = HEADER_STRUCT.unpack_from(raw, 0)

    if magic != MAGIC:
        raise ValueError(f"Invalid magic: {magic!r}")
    if version != VERSION:
        raise ValueError(f"Unsupported version: {version}")
    if flags != 0:
        raise ValueError(f"Unsupported flags: {flags}")
    if num_features != NUM_FEATURES:
        raise ValueError(f"Unexpected num_features: {num_features}")
    if not (1 <= if_num <= MAX_TREES) or if_max_nodes != IFOREST_MAX_NODES:
        raise ValueError("Invalid iForest dimensions")
    if not (1 <= gb_num <= MAX_TREES) or gb_max_nodes != GBDT_MAX_NODES:
        raise ValueError("Invalid GBDT dimensions")
    if not math.isfinite(c_norm) or c_norm <= 0.0 or not math.isfinite(base_score):
        raise ValueError("Invalid header floating-point parameters")

    expected_payload = (if_num * if_max_nodes + gb_num * gb_max_nodes) * NODE_SIZE
    if payload_size != expected_payload or len(raw) != (HEADER_SIZE + payload_size):
        raise ValueError("Payload size mismatch")

    actual_digest = hashlib.sha256(raw[:48] + raw[HEADER_SIZE:]).digest()
    if not hmac.compare_digest(actual_digest, sha256_bytes):
        raise ValueError("SHA-256 integrity verification failed")

    offset = HEADER_SIZE
    iforest_trees = []
    for _ in range(if_num):
        nodes = []
        for _ in range(if_max_nodes):
            nodes.append(NODE_STRUCT.unpack_from(raw, offset))
            offset += NODE_SIZE
        _validate_tree(nodes, if_max_nodes, IFOREST_MAX_DEPTH, iforest=True)
        iforest_trees.append(nodes)

    gbdt_trees = []
    for _ in range(gb_num):
        nodes = []
        for _ in range(gb_max_nodes):
            nodes.append(NODE_STRUCT.unpack_from(raw, offset))
            offset += NODE_SIZE
        _validate_tree(nodes, gb_max_nodes, GBDT_MAX_DEPTH)
        gbdt_trees.append(nodes)

    return {
        "header": {
            "version": version,
            "flags": flags,
            "num_features": num_features,
            "iforest_num_trees": if_num,
            "iforest_max_nodes": if_max_nodes,
            "gbdt_num_trees": gb_num,
            "gbdt_max_nodes": gb_max_nodes,
            "iforest_c_norm": c_norm,
            "gbdt_base_score": base_score,
            "payload_size": payload_size,
        },
        "sha256_hex": sha256_bytes.hex(),
        "iforest_trees": iforest_trees,
        "gbdt_trees": gbdt_trees,
    }


def _sanitize_features(features: Sequence[float]) -> list[float]:
    if len(features) != NUM_FEATURES:
        raise ValueError(f"Expected {NUM_FEATURES} features, got {len(features)}")
    out = []
    for v in features:
        try:
            out.append(_float32(v))
        except ValueError:
            out.append(0.0)
    return out


def score_iforest(model: dict, features: Sequence[float]) -> float:
    """Compute Isolation Forest anomaly score in [0.0, 1.0]."""
    clean = _sanitize_features(features)
    trees = model["iforest_trees"]
    c_norm = float(model["header"]["iforest_c_norm"])
    total_path = 0.0
    for tree in trees:
        idx = 0
        leaf_val = 0.0
        for _ in range(IFOREST_MAX_DEPTH + 1):
            f_idx, lc, rc, _, thresh, lval = tree[idx]
            if f_idx < 0:
                leaf_val = lval
                break
            idx = lc if clean[f_idx] <= thresh else rc
        total_path += leaf_val

    avg_path = total_path / float(len(trees))
    score = 2.0 ** (-avg_path / c_norm)
    if not math.isfinite(score):
        return 0.0
    return _float32(min(1.0, max(0.0, score)))


def score_gbdt(model: dict, features: Sequence[float]) -> float:
    """Compute Compact GBDT malware probability in [0.0, 1.0]."""
    clean = _sanitize_features(features)
    logit = float(model["header"]["gbdt_base_score"])
    for tree in model["gbdt_trees"]:
        idx = 0
        leaf_val = 0.0
        for _ in range(GBDT_MAX_DEPTH + 1):
            f_idx, lc, rc, _, thresh, lval = tree[idx]
            if f_idx < 0:
                leaf_val = lval
                break
            idx = lc if clean[f_idx] <= thresh else rc
        logit += leaf_val
    if not math.isfinite(logit):
        return 0.0
    return _float32(_sigmoid(logit))


def _clamp01(x: float) -> float:
    return min(1.0, max(0.0, x))


def _generate_baseline_flows(rng: random.Random, count: int = 256) -> list[list[float]]:
    vectors: list[list[float]] = []
    for _ in range(count):
        vectors.append([
            _clamp01(0.15 + rng.gauss(0.0, 0.06)),  # pkt_rate_norm
            _clamp01(0.18 + rng.gauss(0.0, 0.07)),  # byte_rate_norm
            _clamp01(0.42 + rng.gauss(0.0, 0.08)),  # avg_pkt_size_norm
            _clamp01(0.45 + rng.gauss(0.0, 0.08)),  # payload_entropy
            _clamp01(0.25 + rng.gauss(0.0, 0.07)),  # upload_download_asym
            _clamp01(0.55 + rng.gauss(0.0, 0.09)),  # iat_cv (natural jitter)
            _clamp01(0.08 + rng.gauss(0.0, 0.03)),  # syn_ratio
            _clamp01(0.08 + rng.gauss(0.0, 0.03)),  # rst_fin_ratio
            _clamp01(0.05 + rng.gauss(0.0, 0.03)),  # dst_port_novelty
            _clamp01(0.04 + rng.gauss(0.0, 0.02)),  # unique_dst_ports_norm
            _clamp01(0.04 + rng.gauss(0.0, 0.02)),  # unique_dst_ips_norm
            _clamp01(0.32 + rng.gauss(0.0, 0.06)),  # dns_qname_entropy
            _clamp01(0.03 + rng.gauss(0.0, 0.02)),  # dns_nxdomain_ratio
            _clamp01(0.05 + rng.gauss(0.0, 0.03)),  # tls_ja4_rare_score
            _clamp01(0.01 + rng.gauss(0.0, 0.01)),  # sni_host_mismatch
            _clamp01(0.02 + rng.gauss(0.0, 0.02)),  # ndpi_risk_norm
        ])
    return vectors


def _generate_file_dataset(rng: random.Random) -> tuple[list[list[float]], list[int]]:
    vectors: list[list[float]] = []
    labels: list[int] = []

    for _ in range(160):
        vectors.append([
            _clamp01(0.45 + rng.gauss(0.0, 0.08)),  # max_section_entropy
            _clamp01(0.42 + rng.gauss(0.0, 0.07)),  # overall_entropy
            _clamp01(0.04 + rng.gauss(0.0, 0.03)),  # suspicious_import_ratio
            _clamp01(0.00 + rng.gauss(0.0, 0.01)),  # writable_exec_sections
            _clamp01(0.00 + rng.gauss(0.0, 0.01)),  # packed_name_indicator
            _clamp01(0.05 + rng.gauss(0.0, 0.03)),  # overlay_ratio
            _clamp01(0.38 + rng.gauss(0.0, 0.07)),  # resource_entropy
            _clamp01(0.00 + rng.gauss(0.0, 0.01)),  # has_vba_macro
            _clamp01(0.00 + rng.gauss(0.0, 0.01)),  # pdf_active_actions
            _clamp01(0.00 + rng.gauss(0.0, 0.01)),  # mime_magic_mismatch
            _clamp01(0.05 + rng.gauss(0.0, 0.03)),  # script_obfuscation_score
            _clamp01(0.10 + rng.gauss(0.0, 0.05)),  # archive_depth_norm
            _clamp01(0.08 + rng.gauss(0.0, 0.04)),  # archive_ratio_norm
            _clamp01(0.02 + rng.gauss(0.0, 0.02)),  # pe_timestamp_anomaly
            _clamp01(0.10 + rng.gauss(0.0, 0.05)),  # import_table_sparsity
            _clamp01(0.04 + rng.gauss(0.0, 0.03)),  # tlsh_suspicious_prox
        ])
        labels.append(0)

    for k in range(160):
        archetype = k % 3
        if archetype == 0:
            # Packed / process-injecting executable
            vec = [
                _clamp01(0.93 + rng.gauss(0.0, 0.03)),
                _clamp01(0.89 + rng.gauss(0.0, 0.04)),
                _clamp01(0.82 + rng.gauss(0.0, 0.08)),
                _clamp01(0.75 + rng.gauss(0.0, 0.10)),
                _clamp01(0.90 + rng.gauss(0.0, 0.05)),
                _clamp01(0.35 + rng.gauss(0.0, 0.10)),
                _clamp01(0.85 + rng.gauss(0.0, 0.06)),
                0.0,
                0.0,
                _clamp01(0.10 + rng.gauss(0.0, 0.05)),
                _clamp01(0.15 + rng.gauss(0.0, 0.06)),
                0.0,
                0.0,
                _clamp01(0.85 + rng.gauss(0.0, 0.08)),
                _clamp01(0.80 + rng.gauss(0.0, 0.08)),
                _clamp01(0.78 + rng.gauss(0.0, 0.09)),
            ]
        elif archetype == 1:
            # Weaponized Office macro / active PDF / disguised executable
            vec = [
                _clamp01(0.78 + rng.gauss(0.0, 0.06)),
                _clamp01(0.74 + rng.gauss(0.0, 0.06)),
                _clamp01(0.20 + rng.gauss(0.0, 0.08)),
                0.0,
                0.0,
                _clamp01(0.25 + rng.gauss(0.0, 0.08)),
                _clamp01(0.60 + rng.gauss(0.0, 0.08)),
                _clamp01(0.90 + rng.gauss(0.0, 0.05)),
                _clamp01(0.88 + rng.gauss(0.0, 0.06)),
                _clamp01(0.92 + rng.gauss(0.0, 0.04)),
                _clamp01(0.82 + rng.gauss(0.0, 0.07)),
                _clamp01(0.25 + rng.gauss(0.0, 0.08)),
                _clamp01(0.20 + rng.gauss(0.0, 0.07)),
                0.0,
                0.0,
                _clamp01(0.68 + rng.gauss(0.0, 0.10)),
            ]
        else:
            # Obfuscated dropper script / archive bomb
            vec = [
                _clamp01(0.82 + rng.gauss(0.0, 0.05)),
                _clamp01(0.84 + rng.gauss(0.0, 0.05)),
                _clamp01(0.45 + rng.gauss(0.0, 0.10)),
                0.0,
                0.0,
                _clamp01(0.15 + rng.gauss(0.0, 0.06)),
                _clamp01(0.55 + rng.gauss(0.0, 0.08)),
                0.0,
                0.0,
                _clamp01(0.80 + rng.gauss(0.0, 0.08)),
                _clamp01(0.92 + rng.gauss(0.0, 0.04)),
                _clamp01(0.88 + rng.gauss(0.0, 0.06)),
                _clamp01(0.95 + rng.gauss(0.0, 0.03)),
                0.0,
                0.0,
                _clamp01(0.75 + rng.gauss(0.0, 0.08)),
            ]
        vectors.append(vec)
        labels.append(1)

    return vectors, labels


def build_factory_default(output_path: str | Path) -> Path:
    """Train deterministic baseline iForest + GBDT models and export factory-default.karamazovml."""
    rng = random.Random(42)
    normal_flows = _generate_baseline_flows(rng, count=256)
    file_vectors, file_labels = _generate_file_dataset(rng)

    iforest = fit_iforest(
        normal_flows,
        num_trees=32,
        subsample_size=64,
        max_depth=8,
        seed=42,
    )
    gbdt = fit_gbdt(
        file_vectors,
        file_labels,
        num_trees=24,
        max_depth=4,
        learning_rate=0.25,
    )
    out = export_karamazovml(iforest, gbdt, output_path)
    load_and_verify_karamazovml(out)
    return out


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build or verify .karamazovml models")
    parser.add_argument(
        "--output",
        default="factory-default.karamazovml",
        help="Destination path for factory-default .karamazovml model",
    )
    parser.add_argument(
        "--verify",
        default=None,
        help="Verify an existing .karamazovml model file instead of building",
    )
    args = parser.parse_args(argv)

    if args.verify:
        try:
            info = load_and_verify_karamazovml(args.verify)
        except (OSError, ValueError) as exc:
            print(f"Model verification failed: {exc}", file=sys.stderr)
            return 1
        print(f"VERIFIED sha256={info['sha256_hex']} trees=({info['header']['iforest_num_trees']},{info['header']['gbdt_num_trees']})")
        return 0

    out = build_factory_default(args.output)
    info = load_and_verify_karamazovml(out)
    print(f"BUILT {out} sha256={info['sha256_hex']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
