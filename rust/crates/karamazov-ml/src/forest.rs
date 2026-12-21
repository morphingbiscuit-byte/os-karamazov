//! Phase 4: streaming Isolation Forest variants behind one trait.
//!
//! These are compact re-implementations written for this project's 16-feature vectors, not ports of
//! the reference code of the papers they are named after. They share one score definition,
//! `2^(-average path / c(n))`, so scores are comparable with the file-model scorer.
//!
//! - [`Aif`]: Adaptive Isolation Forest. Batch trees over a recency-biased reservoir, one tree
//!   rebuilt at a time, and a full rebuild with faster forgetting when a Page-Hinkley test sees
//!   the score mean rise. This is the primary detector.
//! - [`OnlineIForest`]: trees that grow by splitting leaves as points arrive, with the oldest
//!   point of a sliding window removed from the counts.
//! - [`DiscIForest`]: fixed-shape trees over discretized features that keep per-node mass counters
//!   for a reference window and the current one (cheap, no tree rebuild).
//! - [`StreamingIForest`]: tumbling windows; the forest is rebuilt from each full window.
//!
//! `update` must only be given vectors that no detector flagged, as with the Python reservoir,
//! otherwise an attacker can teach the model that the attack is normal.

use std::collections::VecDeque;

use crate::drift::PageHinkley;
use crate::model::NUM_FEATURES;
use crate::rng::Rng;

pub type Vec16 = [f32; NUM_FEATURES];

pub trait StreamDetector {
    fn name(&self) -> &'static str;
    /// Anomaly score in [0, 1], higher is more unusual. 0.0 until the model is ready.
    fn score(&self, x: &Vec16) -> f32;
    /// Learn from one presumed-normal vector. Non-finite vectors are ignored.
    fn update(&mut self, x: &Vec16);
    fn ready(&self) -> bool;
    /// Approximate heap bytes held, for budget checks.
    fn memory_bytes(&self) -> usize;
}

/// Average unsuccessful-search path length in a binary tree of `n` points.
pub fn c_factor(n: f64) -> f64 {
    if n <= 1.0 {
        0.0
    } else if n <= 2.0 {
        1.0
    } else {
        2.0 * ((n - 1.0).ln() + 0.577_215_664_9) - 2.0 * (n - 1.0) / n
    }
}

fn finite(x: &Vec16) -> bool {
    x.iter().all(|v| v.is_finite())
}

fn clean(x: &Vec16) -> Vec16 {
    std::array::from_fn(|i| if x[i].is_finite() { x[i] } else { 0.0 })
}

fn to_score(avg_path: f64, c_norm: f64) -> f32 {
    if c_norm <= 0.0 {
        return 0.5;
    }
    (-avg_path / c_norm).exp2().clamp(0.0, 1.0) as f32
}

// ---------------------------------------------------------------- batch tree

#[derive(Debug, Clone, Copy)]
struct TNode {
    feat: i8,
    thr: f32,
    left: u16,
    right: u16,
    size: u16,
}

#[derive(Debug, Clone, Default)]
struct Tree {
    nodes: Vec<TNode>,
}

fn split_feature(s: &[Vec16], rng: &mut Rng) -> Option<(usize, f32, f32)> {
    let start = rng.below(NUM_FEATURES);
    for k in 0..NUM_FEATURES {
        let f = (start + k) % NUM_FEATURES;
        let (mut lo, mut hi) = (f32::MAX, f32::MIN);
        for p in s {
            lo = lo.min(p[f]);
            hi = hi.max(p[f]);
        }
        if hi > lo {
            return Some((f, lo, hi));
        }
    }
    None
}

fn grow(s: &mut [Vec16], depth: usize, max_depth: usize, rng: &mut Rng, nodes: &mut Vec<TNode>) -> u16 {
    let id = nodes.len() as u16;
    let size = s.len().min(u16::MAX as usize) as u16;
    nodes.push(TNode {
        feat: -1,
        thr: 0.0,
        left: 0,
        right: 0,
        size,
    });
    if depth >= max_depth || s.len() <= 1 {
        return id;
    }
    let Some((f, lo, hi)) = split_feature(s, rng) else {
        return id;
    };
    let thr = lo + rng.unit() * (hi - lo);
    let mut i = 0;
    for j in 0..s.len() {
        if s[j][f] <= thr {
            s.swap(i, j);
            i += 1;
        }
    }
    if i == 0 || i == s.len() {
        return id;
    }
    let (l, r) = s.split_at_mut(i);
    let left = grow(l, depth + 1, max_depth, rng, nodes);
    let right = grow(r, depth + 1, max_depth, rng, nodes);
    nodes[id as usize] = TNode {
        feat: f as i8,
        thr,
        left,
        right,
        size,
    };
    id
}

impl Tree {
    fn build(sample: &mut [Vec16], max_depth: usize, rng: &mut Rng) -> Tree {
        let mut nodes = Vec::with_capacity(2 * sample.len() + 1);
        grow(sample, 0, max_depth, rng, &mut nodes);
        Tree { nodes }
    }

    fn path(&self, x: &Vec16) -> f64 {
        let (mut i, mut d) = (0usize, 0.0f64);
        while let Some(n) = self.nodes.get(i) {
            if n.feat < 0 {
                return d + c_factor(n.size as f64);
            }
            i = if x[n.feat as usize] <= n.thr {
                n.left
            } else {
                n.right
            } as usize;
            d += 1.0;
        }
        d
    }

    fn bytes(&self) -> usize {
        self.nodes.capacity() * std::mem::size_of::<TNode>()
    }
}

fn forest_score(trees: &[Tree], x: &Vec16, c_norm: f64) -> f32 {
    if trees.is_empty() {
        return 0.0;
    }
    let x = clean(x);
    let avg = trees.iter().map(|t| t.path(&x)).sum::<f64>() / trees.len() as f64;
    to_score(avg, c_norm)
}

fn rebuild_tree(
    window: &[Vec16],
    subsample: usize,
    depth: usize,
    rng: &mut Rng,
    scratch: &mut Vec<Vec16>,
) -> Tree {
    scratch.clear();
    for _ in 0..subsample.min(window.len()) {
        scratch.push(window[rng.below(window.len())]);
    }
    Tree::build(scratch, depth, rng)
}

// ---------------------------------------------------------------- AIF

#[derive(Debug, Clone, Copy)]
pub struct AifConfig {
    pub trees: usize,
    pub subsample: usize,
    pub max_depth: usize,
    /// Reservoir slots.
    pub window: usize,
    /// Rebuild one tree after this many updates (round robin).
    pub rebuild_every: u32,
    pub seed: u64,
}

impl Default for AifConfig {
    fn default() -> Self {
        AifConfig {
            trees: 32,
            subsample: 64,
            max_depth: 8,
            window: 1024,
            rebuild_every: 32,
            seed: 1,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Aif {
    cfg: AifConfig,
    trees: Vec<Tree>,
    window: Vec<Vec16>,
    scratch: Vec<Vec16>,
    since: u32,
    next: usize,
    boost: usize,
    drifts: u32,
    ph: PageHinkley,
    rng: Rng,
    c_norm: f64,
}

impl Aif {
    pub fn new(cfg: AifConfig) -> Self {
        let cfg = AifConfig {
            trees: cfg.trees.clamp(1, 64),
            subsample: cfg.subsample.clamp(4, 256),
            max_depth: cfg.max_depth.clamp(1, 12),
            window: cfg.window.clamp(cfg.subsample.clamp(4, 256) * 2, 65_536),
            rebuild_every: cfg.rebuild_every.max(1),
            seed: cfg.seed,
        };
        Aif {
            trees: Vec::new(),
            window: Vec::with_capacity(cfg.window),
            scratch: Vec::with_capacity(cfg.subsample),
            since: 0,
            next: 0,
            boost: 0,
            drifts: 0,
            ph: PageHinkley::new(0.005, 2.0),
            rng: Rng::new(cfg.seed),
            c_norm: c_factor(cfg.subsample as f64),
            cfg,
        }
    }

    /// Number of drift events seen so far.
    pub fn drifts(&self) -> u32 {
        self.drifts
    }

    fn rebuild_all(&mut self) {
        self.trees.clear();
        for _ in 0..self.cfg.trees {
            let t = rebuild_tree(
                &self.window,
                self.cfg.subsample,
                self.cfg.max_depth,
                &mut self.rng,
                &mut self.scratch,
            );
            self.trees.push(t);
        }
    }
}

impl StreamDetector for Aif {
    fn name(&self) -> &'static str {
        "AIF"
    }

    fn score(&self, x: &Vec16) -> f32 {
        forest_score(&self.trees, x, self.c_norm)
    }

    fn update(&mut self, x: &Vec16) {
        if !finite(x) {
            return;
        }
        if self.trees.is_empty() {
            self.window.push(*x);
            if self.window.len() >= self.cfg.subsample * 2 {
                self.rebuild_all();
            }
            return;
        }
        if self.ph.push(self.score(x) as f64) {
            self.drifts += 1;
            self.boost = self.cfg.window;
            // Forget fast: keep only the newest quarter before rebuilding from what is left.
            let keep = (self.window.len() / 4)
                .max(self.cfg.subsample * 2)
                .min(self.window.len());
            self.window.drain(..self.window.len() - keep);
        }
        let replace = if self.boost > 0 { 0.5 } else { 0.1 };
        self.boost = self.boost.saturating_sub(1);
        if self.window.len() < self.cfg.window {
            self.window.push(*x);
        } else if self.rng.unit() < replace {
            let i = self.rng.below(self.window.len());
            self.window[i] = *x;
        }
        self.since += 1;
        if self.since >= self.cfg.rebuild_every || self.boost + 1 == self.cfg.window {
            self.since = 0;
            if self.boost + 1 == self.cfg.window {
                self.rebuild_all();
            } else {
                let t = rebuild_tree(
                    &self.window,
                    self.cfg.subsample,
                    self.cfg.max_depth,
                    &mut self.rng,
                    &mut self.scratch,
                );
                self.trees[self.next] = t;
                self.next = (self.next + 1) % self.trees.len();
            }
        }
    }

    fn ready(&self) -> bool {
        !self.trees.is_empty()
    }

    fn memory_bytes(&self) -> usize {
        self.window.capacity() * std::mem::size_of::<Vec16>()
            + self.scratch.capacity() * std::mem::size_of::<Vec16>()
            + self.trees.iter().map(Tree::bytes).sum::<usize>()
    }
}

// ---------------------------------------------------------------- Streaming iForest

#[derive(Debug, Clone)]
pub struct StreamingIForest {
    trees: Vec<Tree>,
    buf: Vec<Vec16>,
    scratch: Vec<Vec16>,
    window: usize,
    n_trees: usize,
    subsample: usize,
    depth: usize,
    rng: Rng,
    c_norm: f64,
}

impl StreamingIForest {
    pub fn new(window: usize, n_trees: usize, subsample: usize, depth: usize, seed: u64) -> Self {
        let subsample = subsample.clamp(4, 256);
        let window = window.clamp(subsample * 2, 65_536);
        StreamingIForest {
            trees: Vec::new(),
            buf: Vec::with_capacity(window),
            scratch: Vec::with_capacity(subsample),
            window,
            n_trees: n_trees.clamp(1, 64),
            subsample,
            depth: depth.clamp(1, 12),
            rng: Rng::new(seed),
            c_norm: c_factor(subsample as f64),
        }
    }
}

impl StreamDetector for StreamingIForest {
    fn name(&self) -> &'static str {
        "Streaming"
    }

    fn score(&self, x: &Vec16) -> f32 {
        forest_score(&self.trees, x, self.c_norm)
    }

    fn update(&mut self, x: &Vec16) {
        if !finite(x) {
            return;
        }
        self.buf.push(*x);
        if self.buf.len() >= self.window {
            self.trees.clear();
            for _ in 0..self.n_trees {
                let t = rebuild_tree(
                    &self.buf,
                    self.subsample,
                    self.depth,
                    &mut self.rng,
                    &mut self.scratch,
                );
                self.trees.push(t);
            }
            self.buf.clear();
        }
    }

    fn ready(&self) -> bool {
        !self.trees.is_empty()
    }

    fn memory_bytes(&self) -> usize {
        self.buf.capacity() * std::mem::size_of::<Vec16>() + self.trees.iter().map(Tree::bytes).sum::<usize>()
    }
}

// ---------------------------------------------------------------- Online iForest

#[derive(Debug, Clone)]
struct ONode {
    feat: i8,
    thr: f32,
    left: u32,
    right: u32,
    count: u32,
    pts: Vec<Vec16>,
}

#[derive(Debug, Clone)]
struct OTree {
    nodes: Vec<ONode>,
}

impl OTree {
    fn new() -> Self {
        OTree {
            nodes: vec![ONode {
                feat: -1,
                thr: 0.0,
                left: 0,
                right: 0,
                count: 0,
                pts: Vec::new(),
            }],
        }
    }

    fn step(&self, i: usize, x: &Vec16) -> usize {
        let n = &self.nodes[i];
        (if x[n.feat as usize] <= n.thr {
            n.left
        } else {
            n.right
        }) as usize
    }

    fn insert(&mut self, x: &Vec16, max_depth: usize, leaf_cap: usize, rng: &mut Rng) {
        let (mut i, mut depth) = (0usize, 0usize);
        while self.nodes[i].feat >= 0 {
            self.nodes[i].count += 1;
            i = self.step(i, x);
            depth += 1;
        }
        self.nodes[i].count += 1;
        self.nodes[i].pts.push(*x);
        if self.nodes[i].pts.len() > leaf_cap && depth < max_depth {
            let pts = std::mem::take(&mut self.nodes[i].pts);
            let Some((f, lo, hi)) = split_feature(&pts, rng) else {
                self.nodes[i].pts = pts;
                return;
            };
            let thr = lo + rng.unit() * (hi - lo);
            let (l, r): (Vec<Vec16>, Vec<Vec16>) = pts.into_iter().partition(|p| p[f] <= thr);
            if l.is_empty() || r.is_empty() {
                // A threshold that rounds onto an edge would only add an empty leaf.
                self.nodes[i].pts = l.into_iter().chain(r).collect();
                return;
            }
            let (li, ri) = (self.nodes.len() as u32, self.nodes.len() as u32 + 1);
            let leaf = |p: Vec<Vec16>| ONode {
                feat: -1,
                thr: 0.0,
                left: 0,
                right: 0,
                count: p.len() as u32,
                pts: p,
            };
            self.nodes.push(leaf(l));
            self.nodes.push(leaf(r));
            let n = &mut self.nodes[i];
            (n.feat, n.thr, n.left, n.right) = (f as i8, thr, li, ri);
        }
    }

    fn remove(&mut self, x: &Vec16) {
        let mut i = 0usize;
        while self.nodes[i].feat >= 0 {
            self.nodes[i].count = self.nodes[i].count.saturating_sub(1);
            i = self.step(i, x);
        }
        let n = &mut self.nodes[i];
        n.count = n.count.saturating_sub(1);
        if let Some(p) = n.pts.iter().position(|p| p == x) {
            n.pts.swap_remove(p);
        }
    }

    fn path(&self, x: &Vec16) -> f64 {
        let (mut i, mut d) = (0usize, 0.0f64);
        while self.nodes[i].feat >= 0 {
            i = self.step(i, x);
            d += 1.0;
        }
        d + c_factor(self.nodes[i].count as f64)
    }
}

#[derive(Debug, Clone)]
pub struct OnlineIForest {
    trees: Vec<OTree>,
    ring: VecDeque<Vec16>,
    window: usize,
    max_depth: usize,
    leaf_cap: usize,
    rng: Rng,
    c_norm: f64,
}

impl OnlineIForest {
    pub fn new(n_trees: usize, window: usize, max_depth: usize, leaf_cap: usize, seed: u64) -> Self {
        let window = window.clamp(16, 65_536);
        OnlineIForest {
            trees: (0..n_trees.clamp(1, 64)).map(|_| OTree::new()).collect(),
            ring: VecDeque::with_capacity(window),
            window,
            max_depth: max_depth.clamp(1, 12),
            leaf_cap: leaf_cap.clamp(2, 64),
            rng: Rng::new(seed),
            c_norm: c_factor(window as f64),
        }
    }
}

impl StreamDetector for OnlineIForest {
    fn name(&self) -> &'static str {
        "Online"
    }

    fn score(&self, x: &Vec16) -> f32 {
        if !self.ready() {
            return 0.0;
        }
        let x = clean(x);
        let avg = self.trees.iter().map(|t| t.path(&x)).sum::<f64>() / self.trees.len() as f64;
        to_score(avg, self.c_norm.min(c_factor(self.ring.len() as f64)))
    }

    fn update(&mut self, x: &Vec16) {
        if !finite(x) {
            return;
        }
        if self.ring.len() == self.window {
            if let Some(old) = self.ring.pop_front() {
                for t in &mut self.trees {
                    t.remove(&old);
                }
            }
        }
        for t in &mut self.trees {
            t.insert(x, self.max_depth, self.leaf_cap, &mut self.rng);
        }
        self.ring.push_back(*x);
    }

    fn ready(&self) -> bool {
        self.ring.len() >= self.window.min(64)
    }

    fn memory_bytes(&self) -> usize {
        let pt = std::mem::size_of::<Vec16>();
        self.ring.capacity() * pt
            + self
                .trees
                .iter()
                .map(|t| {
                    t.nodes.capacity() * std::mem::size_of::<ONode>()
                        + t.nodes.iter().map(|n| n.pts.capacity() * pt).sum::<usize>()
                })
                .sum::<usize>()
    }
}

// ---------------------------------------------------------------- Discretized iForest

const BINS: usize = 16;

#[derive(Debug, Clone)]
struct DTree {
    feat: Vec<u8>,
    cut: Vec<u8>,
    latest: Vec<u32>,
    reference: Vec<u32>,
}

#[derive(Debug, Clone)]
pub struct DiscIForest {
    trees: Vec<DTree>,
    depth: usize,
    window: u32,
    seen: u32,
    have_ref: bool,
    c_norm: f64,
}

fn bin(v: f32) -> u8 {
    ((v.clamp(0.0, 0.999_999) * BINS as f32) as usize).min(BINS - 1) as u8
}

impl DiscIForest {
    pub fn new(n_trees: usize, depth: usize, window: u32, seed: u64) -> Self {
        let depth = depth.clamp(1, 10);
        let mut rng = Rng::new(seed);
        let internal = (1usize << depth) - 1;
        let total = (1usize << (depth + 1)) - 1;
        let trees = (0..n_trees.clamp(1, 64))
            .map(|_| DTree {
                feat: (0..internal).map(|_| rng.below(NUM_FEATURES) as u8).collect(),
                cut: (0..internal).map(|_| 1 + rng.below(BINS - 1) as u8).collect(),
                latest: vec![0; total],
                reference: vec![0; total],
            })
            .collect();
        DiscIForest {
            trees,
            depth,
            window: window.max(32),
            seen: 0,
            have_ref: false,
            c_norm: c_factor(window.max(32) as f64),
        }
    }

    fn walk(&self, t: &DTree, x: &Vec16, learn: bool, counts: &mut [u32]) -> f64 {
        let (mut i, mut d) = (0usize, 0usize);
        loop {
            if learn {
                counts[i] += 1;
            }
            if d >= self.depth {
                return if learn {
                    d as f64
                } else {
                    d as f64 + c_factor(t.reference[i] as f64)
                };
            }
            if !learn {
                let mass = t.reference[i];
                if mass <= 1 {
                    return d as f64 + c_factor(mass as f64);
                }
            }
            i = 2 * i + 1 + usize::from(bin(x[t.feat[i] as usize]) >= t.cut[i]);
            d += 1;
        }
    }
}

impl StreamDetector for DiscIForest {
    fn name(&self) -> &'static str {
        "Discretized"
    }

    fn score(&self, x: &Vec16) -> f32 {
        if !self.ready() {
            return 0.0;
        }
        let x = clean(x);
        let avg = self
            .trees
            .iter()
            .map(|t| self.walk(t, &x, false, &mut []))
            .sum::<f64>()
            / self.trees.len() as f64;
        to_score(avg, self.c_norm)
    }

    fn update(&mut self, x: &Vec16) {
        if !finite(x) {
            return;
        }
        for k in 0..self.trees.len() {
            let mut latest = std::mem::take(&mut self.trees[k].latest);
            self.walk(&self.trees[k], x, true, &mut latest);
            self.trees[k].latest = latest;
        }
        self.seen += 1;
        if self.seen >= self.window {
            for t in &mut self.trees {
                std::mem::swap(&mut t.reference, &mut t.latest);
                t.latest.iter_mut().for_each(|c| *c = 0);
            }
            self.have_ref = true;
            self.seen = 0;
        }
    }

    fn ready(&self) -> bool {
        self.have_ref
    }

    fn memory_bytes(&self) -> usize {
        self.trees
            .iter()
            .map(|t| {
                t.feat.capacity() + t.cut.capacity() + 4 * (t.latest.capacity() + t.reference.capacity())
            })
            .sum()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn streaming_window_is_capped() {
        let d = StreamingIForest::new(usize::MAX, 8, 64, 8, 1);
        assert!(d.window <= 65_536);
    }

    fn normal(r: &mut Rng) -> Vec16 {
        std::array::from_fn(|i| (0.2 + 0.02 * i as f32 + 0.05 * r.bell()).clamp(0.0, 1.0))
    }

    fn detectors() -> Vec<Box<dyn StreamDetector>> {
        vec![
            Box::new(Aif::new(AifConfig::default())),
            Box::new(OnlineIForest::new(32, 256, 8, 8, 2)),
            Box::new(DiscIForest::new(32, 8, 256, 3)),
            Box::new(StreamingIForest::new(512, 32, 64, 8, 4)),
        ]
    }

    #[test]
    fn c_factor_matches_known_values() {
        assert_eq!(c_factor(1.0), 0.0);
        assert_eq!(c_factor(2.0), 1.0);
        assert!((c_factor(256.0) - 10.2447).abs() < 1e-3);
    }

    #[test]
    fn every_detector_separates_planted_anomalies() {
        for mut d in detectors() {
            let mut r = Rng::new(11);
            for _ in 0..3000 {
                d.update(&normal(&mut r));
            }
            assert!(d.ready(), "{}", d.name());
            let n: f32 = (0..200).map(|_| d.score(&normal(&mut r))).sum::<f32>() / 200.0;
            let a: f32 = (0..200).map(|_| d.score(&[0.95; NUM_FEATURES])).sum::<f32>() / 200.0;
            assert!(a > n + 0.1, "{}: normal {n} anomaly {a}", d.name());
            assert!((0.0..=1.0).contains(&a) && (0.0..=1.0).contains(&n));
        }
    }

    #[test]
    fn non_finite_input_is_ignored_and_scores_stay_finite() {
        for mut d in detectors() {
            let mut r = Rng::new(5);
            for _ in 0..1500 {
                d.update(&normal(&mut r));
            }
            let mut bad = normal(&mut r);
            bad[3] = f32::NAN;
            d.update(&bad);
            let s = d.score(&bad);
            assert!(s.is_finite() && (0.0..=1.0).contains(&s), "{}", d.name());
        }
    }

    #[test]
    fn memory_stays_bounded_over_a_long_stream() {
        for mut d in detectors() {
            let mut r = Rng::new(9);
            for _ in 0..4000 {
                d.update(&normal(&mut r));
            }
            let mid = d.memory_bytes();
            for _ in 0..20_000 {
                d.update(&normal(&mut r));
            }
            assert!(
                d.memory_bytes() < mid * 3 + 4096,
                "{}: {} -> {}",
                d.name(),
                mid,
                d.memory_bytes()
            );
        }
    }

    #[test]
    fn aif_notices_a_shift_in_normal_traffic() {
        let mut d = Aif::new(AifConfig::default());
        let mut r = Rng::new(21);
        for _ in 0..3000 {
            d.update(&normal(&mut r));
        }
        let shifted = |r: &mut Rng| -> Vec16 {
            std::array::from_fn(|i| (0.45 + 0.02 * i as f32 + 0.05 * r.bell()).clamp(0.0, 1.0))
        };
        let before = d.score(&shifted(&mut r));
        for _ in 0..3000 {
            d.update(&shifted(&mut r));
        }
        assert!(d.drifts() >= 1);
        assert!(d.score(&shifted(&mut r)) < before);
    }
}
