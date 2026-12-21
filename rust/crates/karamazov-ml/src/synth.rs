//! Deterministic synthetic flow generator for tests and benchmarks.
//!
//! This is not real traffic. It plants anomalies on features that carry signal in the Python
//! trainer (1, 4, 11 to 15) and a benign drift on features 0, 2 and 5, so detectors can be
//! compared on identical, repeatable input. Results on it say nothing about live networks.

use crate::forest::{StreamDetector, Vec16};
use crate::model::NUM_FEATURES;
use crate::rng::Rng;

const CENTERS: [f32; NUM_FEATURES] = [
    0.15, 0.10, 0.12, 0.40, 0.20, 0.45, 0.30, 0.55, 0.08, 0.08, 0.05, 0.25, 0.05, 0.04, 0.10, 0.08,
];
const ANOMALY_FEATURES: [usize; 7] = [1, 4, 11, 12, 13, 14, 15];
const DRIFT_FEATURES: [usize; 3] = [0, 2, 5];

pub struct Synth {
    rng: Rng,
    /// Benign shift added to the drift features of normal flows.
    pub drift: f32,
}

impl Synth {
    pub fn new(seed: u64) -> Self {
        Synth {
            rng: Rng::new(seed),
            drift: 0.0,
        }
    }

    pub fn normal(&mut self) -> Vec16 {
        let mut v = [0.0f32; NUM_FEATURES];
        for (i, c) in CENTERS.iter().enumerate() {
            let shift = if DRIFT_FEATURES.contains(&i) {
                self.drift
            } else {
                0.0
            };
            v[i] = (c + shift + 0.05 * self.rng.bell()).clamp(0.0, 1.0);
        }
        v
    }

    pub fn anomaly(&mut self) -> Vec16 {
        let mut v = self.normal();
        for &i in &ANOMALY_FEATURES {
            v[i] = (v[i] + 0.3 + 0.3 * self.rng.unit()).clamp(0.0, 1.0);
        }
        v
    }
}

/// Probability that a random anomaly scores above a random normal flow (ties count half).
pub fn auc(normal: &[f32], anomalous: &[f32]) -> f64 {
    let mut wins = 0.0;
    for &a in anomalous {
        for &n in normal {
            wins += if a > n {
                1.0
            } else if a == n {
                0.5
            } else {
                0.0
            };
        }
    }
    wins / (normal.len() * anomalous.len()) as f64
}

/// Score `n` fresh normal and `n` fresh anomalous flows and return their AUC.
pub fn measure_auc(d: &dyn StreamDetector, s: &mut Synth, n: usize) -> f64 {
    let normal: Vec<f32> = (0..n).map(|_| d.score(&s.normal())).collect();
    let bad: Vec<f32> = (0..n).map(|_| d.score(&s.anomaly())).collect();
    auc(&normal, &bad)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generator_is_deterministic_and_in_range() {
        let (mut a, mut b) = (Synth::new(4), Synth::new(4));
        for _ in 0..50 {
            let (x, y) = (a.anomaly(), b.anomaly());
            assert_eq!(x, y);
            assert!(x.iter().all(|v| (0.0..=1.0).contains(v)));
        }
    }

    #[test]
    fn auc_edges() {
        assert_eq!(auc(&[0.1, 0.2], &[0.9, 0.8]), 1.0);
        assert_eq!(auc(&[0.9], &[0.1]), 0.0);
        assert_eq!(auc(&[0.5], &[0.5]), 0.5);
    }
}
