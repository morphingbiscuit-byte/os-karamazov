//! Online Welford baseline with the anti-poisoning score gate (port of `karamazov_welford_*`).

use crate::model::NUM_FEATURES;

pub const POISON_SCORE_THRESHOLD: f32 = 20.0;

#[derive(Debug, Clone, Default)]
pub struct Welford {
    mean: [f64; NUM_FEATURES],
    m2: [f64; NUM_FEATURES],
    count: u64,
}

impl Welford {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn count(&self) -> u64 {
        self.count
    }

    /// Accept only finite, non-negative threat scores below 20.0 and fully finite vectors.
    pub fn update(&mut self, features: &[f32; NUM_FEATURES], threat_score: f32) -> bool {
        if self.count == u64::MAX
            || !threat_score.is_finite()
            || !(0.0..POISON_SCORE_THRESHOLD).contains(&threat_score)
            || features.iter().any(|v| !v.is_finite())
        {
            return false;
        }
        self.count += 1;
        let inv_n = 1.0 / self.count as f64;
        for (i, &f) in features.iter().enumerate() {
            let x = f as f64;
            let delta = x - self.mean[i];
            self.mean[i] += delta * inv_n;
            self.m2[i] += delta * (x - self.mean[i]);
        }
        true
    }

    /// Maximum absolute z-score across features; 0.0 with fewer than 2 clean samples.
    pub fn max_zscore(&self, features: &[f32; NUM_FEATURES]) -> f32 {
        if self.count < 2 {
            return 0.0;
        }
        let denom = (self.count - 1) as f64;
        let mut max_z = 0.0f64;
        for (i, &f) in features.iter().enumerate() {
            let x = if f.is_finite() { f as f64 } else { self.mean[i] };
            let var = self.m2[i] / denom;
            let diff = (x - self.mean[i]).abs();
            let z = if var > 1e-12 {
                diff / var.sqrt()
            } else if diff > 1e-6 {
                diff / 1e-3
            } else {
                0.0
            };
            if z.is_finite() && z > max_z {
                max_z = z;
            }
        }
        if max_z > f32::MAX as f64 {
            f32::MAX
        } else {
            max_z as f32
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gate_rejects_poison_and_nonfinite() {
        let mut w = Welford::new();
        let v = [1.0f32; NUM_FEATURES];
        assert!(w.update(&v, 19.9));
        assert!(!w.update(&v, 20.0));
        assert!(!w.update(&v, f32::NAN));
        assert!(!w.update(&v, -0.1));
        let mut bad = v;
        bad[3] = f32::INFINITY;
        assert!(!w.update(&bad, 0.0));
        assert_eq!(w.count(), 1);
        assert_eq!(w.max_zscore(&v), 0.0);
    }

    #[test]
    fn zscore_flags_outlier() {
        let mut w = Welford::new();
        for i in 0..100 {
            let mut v = [1.0f32; NUM_FEATURES];
            v[0] = 1.0 + (i % 5) as f32 * 0.1;
            assert!(w.update(&v, 0.0));
        }
        let mut out = [1.2f32; NUM_FEATURES];
        out[0] = 50.0;
        assert!(w.max_zscore(&out) > 10.0);
    }
}
