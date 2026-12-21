//! Phase 5: adaptive baselines and drift detection.
//!
//! `Ewma` is a per-feature exponentially weighted mean and variance, so "normal" follows slow
//! change without a reset. `PageHinkley` watches one stream (here the anomaly score) and raises a
//! flag when its mean moves up by more than a tolerance, which is the cue to forget faster.

use crate::model::NUM_FEATURES;

#[derive(Debug, Clone)]
pub struct Ewma {
    alpha: f64,
    mean: [f64; NUM_FEATURES],
    var: [f64; NUM_FEATURES],
    n: u64,
}

impl Ewma {
    /// `alpha` in (0, 1]: weight of the newest sample. 0.01 forgets over roughly 100 samples.
    pub fn new(alpha: f64) -> Self {
        Ewma {
            alpha: alpha.clamp(1e-6, 1.0),
            mean: [0.0; NUM_FEATURES],
            var: [0.0; NUM_FEATURES],
            n: 0,
        }
    }

    pub fn update(&mut self, x: &[f32; NUM_FEATURES]) {
        if x.iter().any(|v| !v.is_finite()) {
            return;
        }
        self.n += 1;
        // Start as a plain running mean so the first samples are not dragged toward zero.
        let a = self.alpha.max(1.0 / self.n as f64);
        for (i, &v) in x.iter().enumerate() {
            let d = v as f64 - self.mean[i];
            self.mean[i] += a * d;
            self.var[i] = (1.0 - a) * (self.var[i] + a * d * d);
        }
    }

    pub fn mean(&self) -> &[f64; NUM_FEATURES] {
        &self.mean
    }

    /// Largest absolute z-score over the features; 0 until 30 samples have been seen.
    pub fn max_z(&self, x: &[f32; NUM_FEATURES]) -> f32 {
        if self.n < 30 {
            return 0.0;
        }
        let mut worst = 0.0f64;
        for (i, &v) in x.iter().enumerate() {
            let sd = self.var[i].sqrt().max(1e-3);
            worst = worst.max(((v as f64 - self.mean[i]) / sd).abs());
        }
        worst.min(1e6) as f32
    }
}

/// One-sided Page-Hinkley test for an upward shift of the mean.
#[derive(Debug, Clone)]
pub struct PageHinkley {
    delta: f64,
    lambda: f64,
    mean: f64,
    n: u64,
    cum: f64,
    min_cum: f64,
}

impl PageHinkley {
    /// `delta`: shift ignored as noise. `lambda`: accumulated excess that counts as drift.
    pub fn new(delta: f64, lambda: f64) -> Self {
        PageHinkley {
            delta,
            lambda,
            mean: 0.0,
            n: 0,
            cum: 0.0,
            min_cum: 0.0,
        }
    }

    /// Returns true once when drift is detected, then restarts.
    pub fn push(&mut self, x: f64) -> bool {
        if !x.is_finite() {
            return false;
        }
        self.n += 1;
        self.mean += (x - self.mean) / self.n as f64;
        self.cum += x - self.mean - self.delta;
        self.min_cum = self.min_cum.min(self.cum);
        if self.n > 30 && self.cum - self.min_cum > self.lambda {
            *self = PageHinkley::new(self.delta, self.lambda);
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::Rng;

    #[test]
    fn ewma_follows_a_shift_and_flags_outliers() {
        let mut e = Ewma::new(0.05);
        let mut r = Rng::new(1);
        let base =
            |r: &mut Rng, c: f32| -> [f32; NUM_FEATURES] { std::array::from_fn(|_| c + 0.05 * r.bell()) };
        for _ in 0..500 {
            e.update(&base(&mut r, 0.2));
        }
        assert!(e.max_z(&base(&mut r, 0.2)) < 6.0);
        assert!(e.max_z(&[0.9; NUM_FEATURES]) > 10.0);
        for _ in 0..500 {
            e.update(&base(&mut r, 0.5));
        }
        assert!((e.mean()[0] - 0.5).abs() < 0.05);
    }

    #[test]
    fn page_hinkley_is_quiet_on_stationary_and_fires_on_a_rise() {
        let mut r = Rng::new(3);
        let mut ph = PageHinkley::new(0.01, 3.0);
        assert!((0..5000).all(|_| !ph.push(0.3 + 0.05 * r.bell() as f64)));
        let fired = (0..300).any(|_| ph.push(0.6 + 0.05 * r.bell() as f64));
        assert!(fired);
        assert!(!ph.push(f64::NAN));
    }
}
