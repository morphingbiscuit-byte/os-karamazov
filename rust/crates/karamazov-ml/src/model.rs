//! `.karamazovml` v1: 80-byte little-endian header, 16-byte nodes, embedded SHA-256.
//!
//! Mirrors `daemon/karamazov-ml/karamazov_ml.c` and `train_karamazov_ml.py`. The checksum is an
//! integrity check, not authentication.

use crate::sha256::Sha256;
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::path::Path;

pub const MAGIC: [u8; 4] = *b"AGML";
pub const VERSION: u32 = 1;
pub const NUM_FEATURES: usize = 16;
pub const MAX_TREES: u32 = 64;
pub const IFOREST_MAX_NODES: u32 = 511;
pub const IFOREST_MAX_DEPTH: usize = 8;
pub const GBDT_MAX_NODES: u32 = 63;
pub const GBDT_MAX_DEPTH: usize = 5;
pub const HEADER_SIZE: usize = 80;
pub const NODE_SIZE: usize = 16;
pub const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoadError {
    Io,
    Length,
    Magic,
    Version,
    Flags,
    NumFeatures,
    IforestDims,
    GbdtDims,
    HeaderFloat,
    PayloadSize,
    Checksum,
    Reserved,
    NonFinite,
    NegativePath,
    LeafHasChildren,
    BadFeature,
    BadChild,
    ChildLoop,
    Cycle,
    TooDeep,
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid .karamazovml: {self:?}")
    }
}

impl std::error::Error for LoadError {}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Header {
    pub version: u32,
    pub flags: u32,
    pub num_features: u32,
    pub iforest_num_trees: u32,
    pub iforest_max_nodes: u32,
    pub gbdt_num_trees: u32,
    pub gbdt_max_nodes: u32,
    pub iforest_c_norm: f32,
    pub gbdt_base_score: f32,
    pub payload_size: u64,
    pub sha256: [u8; 32],
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Node {
    pub feature_idx: i16,
    pub left: i16,
    pub right: i16,
    pub reserved: u16,
    pub threshold: f32,
    pub leaf_value: f32,
}

/// A verified model. Trees are contiguous: tree `t` is `nodes[t * max_nodes..(t + 1) * max_nodes]`.
#[derive(Debug, Clone)]
pub struct Model {
    header: Header,
    iforest: Vec<Node>,
    gbdt: Vec<Node>,
}

fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn lef32(b: &[u8], o: usize) -> f32 {
    f32::from_bits(le32(b, o))
}

fn lei16(b: &[u8], o: usize) -> i16 {
    i16::from_le_bytes([b[o], b[o + 1]])
}

fn decode_header(b: &[u8]) -> Header {
    let mut sha256 = [0u8; 32];
    sha256.copy_from_slice(&b[48..80]);
    Header {
        version: le32(b, 4),
        flags: le32(b, 8),
        num_features: le32(b, 12),
        iforest_num_trees: le32(b, 16),
        iforest_max_nodes: le32(b, 20),
        gbdt_num_trees: le32(b, 24),
        gbdt_max_nodes: le32(b, 28),
        iforest_c_norm: lef32(b, 32),
        gbdt_base_score: lef32(b, 36),
        payload_size: u64::from_le_bytes(b[40..48].try_into().expect("8 bytes")),
        sha256,
    }
}

fn decode_nodes(b: &[u8], count: usize) -> Vec<Node> {
    (0..count)
        .map(|i| {
            let o = i * NODE_SIZE;
            Node {
                feature_idx: lei16(b, o),
                left: lei16(b, o + 2),
                right: lei16(b, o + 4),
                reserved: u16::from_le_bytes([b[o + 6], b[o + 7]]),
                threshold: lef32(b, o + 8),
                leaf_value: lef32(b, o + 12),
            }
        })
        .collect()
}

fn validate_tree(nodes: &[Node], max_depth: usize, is_iforest: bool) -> Result<(), LoadError> {
    let max_nodes = nodes.len();
    for (i, n) in nodes.iter().enumerate() {
        if n.reserved != 0 {
            return Err(LoadError::Reserved);
        }
        if !n.threshold.is_finite() || !n.leaf_value.is_finite() {
            return Err(LoadError::NonFinite);
        }
        if n.feature_idx == -1 {
            if is_iforest && n.leaf_value < 0.0 {
                return Err(LoadError::NegativePath);
            }
            if n.left != -1 || n.right != -1 {
                return Err(LoadError::LeafHasChildren);
            }
        } else {
            if n.feature_idx < 0 || n.feature_idx as usize >= NUM_FEATURES {
                return Err(LoadError::BadFeature);
            }
            if n.left < 0 || n.left as usize >= max_nodes || n.right < 0 || n.right as usize >= max_nodes {
                return Err(LoadError::BadChild);
            }
            if n.left as usize == i || n.right as usize == i || n.left == n.right {
                return Err(LoadError::ChildLoop);
            }
        }
    }

    // Iterative DFS from the root: each node is entered at most once, so a revisit means a cycle
    // or a shared node. Depth is bounded by max_depth.
    let mut color = vec![0u8; max_nodes];
    let mut stack: Vec<(usize, usize, u8)> = Vec::with_capacity(max_depth + 2);
    stack.push((0, 0, 0));
    color[0] = 1;
    while let Some(top) = stack.last_mut() {
        let (u, d, step) = *top;
        let n = &nodes[u];
        if n.feature_idx < 0 {
            color[u] = 2;
            stack.pop();
            continue;
        }
        if d >= max_depth {
            return Err(LoadError::TooDeep);
        }
        let child = match step {
            0 => n.left as usize,
            1 => n.right as usize,
            _ => {
                color[u] = 2;
                stack.pop();
                continue;
            }
        };
        top.2 = step + 1;
        if color[child] != 0 {
            return Err(LoadError::Cycle);
        }
        color[child] = 1;
        stack.push((child, d + 1, 0));
    }
    Ok(())
}

impl Model {
    /// Verify and decode a model buffer. Returns the same accept/reject decision as the C loader.
    pub fn from_bytes(buf: &[u8]) -> Result<Model, LoadError> {
        if buf.len() < HEADER_SIZE || buf.len() > MAX_FILE_BYTES {
            return Err(LoadError::Length);
        }
        if buf[0..4] != MAGIC {
            return Err(LoadError::Magic);
        }
        let h = decode_header(buf);
        if h.version != VERSION {
            return Err(LoadError::Version);
        }
        if h.flags != 0 {
            return Err(LoadError::Flags);
        }
        if h.num_features as usize != NUM_FEATURES {
            return Err(LoadError::NumFeatures);
        }
        if h.iforest_num_trees < 1
            || h.iforest_num_trees > MAX_TREES
            || h.iforest_max_nodes != IFOREST_MAX_NODES
        {
            return Err(LoadError::IforestDims);
        }
        if h.gbdt_num_trees < 1 || h.gbdt_num_trees > MAX_TREES || h.gbdt_max_nodes != GBDT_MAX_NODES {
            return Err(LoadError::GbdtDims);
        }
        if !h.iforest_c_norm.is_finite() || h.iforest_c_norm <= 0.0 || !h.gbdt_base_score.is_finite() {
            return Err(LoadError::HeaderFloat);
        }

        let if_count = (h.iforest_num_trees * h.iforest_max_nodes) as usize;
        let gb_count = (h.gbdt_num_trees * h.gbdt_max_nodes) as usize;
        let expected = ((if_count + gb_count) * NODE_SIZE) as u64;
        if h.payload_size != expected || buf.len() as u64 != HEADER_SIZE as u64 + h.payload_size {
            return Err(LoadError::PayloadSize);
        }

        let mut hasher = Sha256::new();
        hasher.update(&buf[..48]);
        hasher.update(&buf[HEADER_SIZE..]);
        let digest = hasher.finalize();
        // Constant-time compare, matching the C and Python loaders.
        let diff = digest
            .iter()
            .zip(h.sha256.iter())
            .fold(0u8, |a, (x, y)| a | (x ^ y));
        if diff != 0 {
            return Err(LoadError::Checksum);
        }

        let payload = &buf[HEADER_SIZE..];
        let iforest = decode_nodes(payload, if_count);
        let gbdt = decode_nodes(&payload[if_count * NODE_SIZE..], gb_count);

        for tree in iforest.chunks_exact(h.iforest_max_nodes as usize) {
            validate_tree(tree, IFOREST_MAX_DEPTH, true)?;
        }
        for tree in gbdt.chunks_exact(h.gbdt_max_nodes as usize) {
            validate_tree(tree, GBDT_MAX_DEPTH, false)?;
        }
        Ok(Model {
            header: h,
            iforest,
            gbdt,
        })
    }

    /// Read at most `MAX_FILE_BYTES + 1` bytes, then verify.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Model, LoadError> {
        let f = File::open(path).map_err(|_| LoadError::Io)?;
        let mut buf = Vec::new();
        f.take(MAX_FILE_BYTES as u64 + 1)
            .read_to_end(&mut buf)
            .map_err(|_| LoadError::Io)?;
        Self::from_bytes(&buf)
    }

    pub fn header(&self) -> &Header {
        &self.header
    }

    pub fn sha256_hex(&self) -> String {
        self.header.sha256.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Isolation Forest anomaly score in [0, 1]. Non-finite features score as 0.0.
    pub fn score_iforest(&self, features: &[f32; NUM_FEATURES]) -> f32 {
        let clean = sanitize(features);
        let per_tree = self.header.iforest_max_nodes as usize;
        let mut total = 0.0f64;
        for tree in self.iforest.chunks_exact(per_tree) {
            total += walk(tree, &clean, IFOREST_MAX_DEPTH) as f64;
        }
        let avg = total / self.header.iforest_num_trees as f64;
        let score = (2.0f64).powf(-avg / self.header.iforest_c_norm as f64);
        if !score.is_finite() || score < 0.0 {
            return 0.0;
        }
        if score > 1.0 {
            return 1.0;
        }
        score as f32
    }

    /// Compact GBDT malware probability in [0, 1].
    pub fn score_gbdt(&self, features: &[f32; NUM_FEATURES]) -> f32 {
        let clean = sanitize(features);
        let per_tree = self.header.gbdt_max_nodes as usize;
        let mut logit = self.header.gbdt_base_score as f64;
        for tree in self.gbdt.chunks_exact(per_tree) {
            logit += walk(tree, &clean, GBDT_MAX_DEPTH) as f64;
        }
        if !logit.is_finite() {
            return 0.0;
        }
        if logit >= 40.0 {
            return 1.0;
        }
        if logit <= -40.0 {
            return 0.0;
        }
        let p = 1.0 / (1.0 + (-logit).exp());
        p.clamp(0.0, 1.0) as f32
    }
}

fn sanitize(f: &[f32; NUM_FEATURES]) -> [f32; NUM_FEATURES] {
    let mut out = *f;
    for v in out.iter_mut() {
        if !v.is_finite() {
            *v = 0.0;
        }
    }
    out
}

/// Fixed-depth traversal; a tree that does not reach a leaf contributes 0.0, as in C and Python.
fn walk(tree: &[Node], x: &[f32; NUM_FEATURES], max_depth: usize) -> f32 {
    let mut idx: i16 = 0;
    for _ in 0..=max_depth {
        if idx < 0 || idx as usize >= tree.len() {
            break;
        }
        let n = &tree[idx as usize];
        if n.feature_idx < 0 {
            return n.leaf_value;
        }
        let f = n.feature_idx as usize;
        if f >= NUM_FEATURES {
            break;
        }
        idx = if x[f] <= n.threshold { n.left } else { n.right };
    }
    0.0
}
