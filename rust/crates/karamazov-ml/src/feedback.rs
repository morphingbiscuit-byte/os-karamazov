//! Phase 7: admin feedback learning.
//!
//! Labels from an administrator move one alert cutoff in small, bounded steps and can suppress a
//! noisy source. They never retrain a model and never change what the rules engine does. Two hard
//! limits keep feedback from being used to blind the sensor: the cutoff cannot leave
//! `[floor, ceiling]`, and a suppressed source still alerts when its score reaches `hard_alert`.

use std::collections::VecDeque;

use crate::sketch::hash_key;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    /// The alert was wrong: raise the cutoff a little.
    FalsePositive,
    /// The alert was right: lower the cutoff a little.
    Confirmed,
}

#[derive(Debug, Clone, Copy)]
pub struct FeedbackConfig {
    pub initial_cutoff: f32,
    pub floor: f32,
    pub ceiling: f32,
    /// Largest cutoff change per label.
    pub step: f32,
    /// Scores at or above this always alert, even for a suppressed source.
    pub hard_alert: f32,
    /// Repeated false positives from one source before it is suppressed.
    pub suppress_after: u8,
    pub ring: usize,
    pub suppress_slots: usize,
}

impl Default for FeedbackConfig {
    fn default() -> Self {
        FeedbackConfig {
            initial_cutoff: 0.78,
            floor: 0.60,
            ceiling: 0.95,
            step: 0.01,
            hard_alert: 0.95,
            suppress_after: 3,
            ring: 128,
            suppress_slots: 64,
        }
    }
}

#[derive(Debug, Clone)]
pub struct Feedback {
    cfg: FeedbackConfig,
    cutoff: f32,
    ring: VecDeque<(u64, Label)>,
    fp_counts: VecDeque<(u64, u8)>,
}

impl Feedback {
    pub fn new(cfg: FeedbackConfig) -> Self {
        // A non-finite value would make `f32::clamp` panic later, so each one gets a safe default.
        let floor = if cfg.floor.is_finite() {
            cfg.floor.clamp(0.0, 1.0)
        } else {
            0.60
        };
        let ceiling = if cfg.ceiling.is_finite() {
            cfg.ceiling.clamp(floor, 1.0)
        } else {
            1.0
        };
        let step = if cfg.step.is_finite() {
            cfg.step.clamp(0.0, 0.05)
        } else {
            0.01
        };
        let hard_alert = if cfg.hard_alert.is_finite() {
            cfg.hard_alert.clamp(floor, ceiling)
        } else {
            ceiling
        };
        let initial_cutoff = if cfg.initial_cutoff.is_finite() {
            cfg.initial_cutoff
        } else {
            ceiling
        };
        let cfg = FeedbackConfig {
            floor,
            ceiling,
            step,
            hard_alert,
            initial_cutoff,
            ring: cfg.ring.max(1),
            suppress_slots: cfg.suppress_slots.max(1),
            ..cfg
        };
        let cutoff = cfg.initial_cutoff.clamp(cfg.floor, cfg.ceiling);
        Feedback {
            cfg,
            cutoff,
            ring: VecDeque::new(),
            fp_counts: VecDeque::new(),
        }
    }

    pub fn cutoff(&self) -> f32 {
        self.cutoff
    }

    /// Record one admin label for an alert on `source` (any stable key, such as the source address).
    pub fn record(&mut self, source: &[u8], score: f32, label: Label) {
        if !score.is_finite() {
            return;
        }
        let key = hash_key(0x6665_6564, source);
        if self.ring.len() == self.cfg.ring {
            self.ring.pop_front();
        }
        self.ring.push_back((key, label));

        let moved = match label {
            Label::FalsePositive => (score + 0.01 - self.cutoff).clamp(0.0, self.cfg.step),
            Label::Confirmed => (score - 0.01 - self.cutoff).clamp(-self.cfg.step, 0.0),
        };
        self.cutoff = (self.cutoff + moved).clamp(self.cfg.floor, self.cfg.ceiling);

        match (label, self.fp_counts.iter_mut().find(|e| e.0 == key)) {
            (Label::FalsePositive, Some(e)) => e.1 = e.1.saturating_add(1),
            (Label::FalsePositive, None) => {
                if self.fp_counts.len() == self.cfg.suppress_slots {
                    self.fp_counts.pop_front();
                }
                self.fp_counts.push_back((key, 1));
            }
            // One confirmed alert clears the history of that source.
            (Label::Confirmed, _) => self.fp_counts.retain(|e| e.0 != key),
        }
    }

    pub fn suppressed(&self, source: &[u8]) -> bool {
        let key = hash_key(0x6665_6564, source);
        self.fp_counts
            .iter()
            .any(|e| e.0 == key && e.1 >= self.cfg.suppress_after)
    }

    /// Whether a score from `source` should raise an alert.
    pub fn should_alert(&self, source: &[u8], score: f32) -> bool {
        if !score.is_finite() {
            return false;
        }
        score >= self.cfg.hard_alert || (score >= self.cutoff && !self.suppressed(source))
    }

    pub fn labels_held(&self) -> usize {
        self.ring.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_finite_config_values_do_not_panic() {
        let nan = f32::NAN;
        let mut f = Feedback::new(FeedbackConfig {
            floor: nan,
            ceiling: nan,
            step: nan,
            hard_alert: nan,
            initial_cutoff: nan,
            ..FeedbackConfig::default()
        });
        f.record(b"a", 0.9, Label::FalsePositive);
        f.record(b"a", 0.9, Label::Confirmed);
        assert!(f.cutoff().is_finite());
    }

    #[test]
    fn cutoff_moves_in_small_steps_and_stays_in_bounds() {
        let mut f = Feedback::new(FeedbackConfig::default());
        f.record(b"a", 0.9, Label::FalsePositive);
        assert!((f.cutoff() - 0.79).abs() < 1e-6);
        for i in 0..1000u32 {
            f.record(&i.to_le_bytes(), 1.0, Label::FalsePositive);
        }
        assert_eq!(f.cutoff(), 0.95);
        for i in 0..1000u32 {
            f.record(&i.to_le_bytes(), 0.0, Label::Confirmed);
        }
        assert_eq!(f.cutoff(), 0.60);
    }

    #[test]
    fn suppression_needs_repeats_and_never_hides_a_hard_alert() {
        let mut f = Feedback::new(FeedbackConfig::default());
        for _ in 0..3 {
            f.record(b"10.0.0.1", 0.8, Label::FalsePositive);
        }
        assert!(f.suppressed(b"10.0.0.1") && !f.suppressed(b"10.0.0.2"));
        assert!(!f.should_alert(b"10.0.0.1", 0.9));
        assert!(f.should_alert(b"10.0.0.1", 0.96));
        assert!(f.should_alert(b"10.0.0.2", 0.9));
        f.record(b"10.0.0.1", 0.9, Label::Confirmed);
        assert!(!f.suppressed(b"10.0.0.1"));
    }

    #[test]
    fn state_is_bounded_and_nan_is_ignored() {
        let mut f = Feedback::new(FeedbackConfig::default());
        for i in 0..10_000u32 {
            f.record(&i.to_le_bytes(), 0.8, Label::FalsePositive);
        }
        assert!(f.labels_held() <= 128 && f.fp_counts.len() <= 64);
        let c = f.cutoff();
        f.record(b"x", f32::NAN, Label::Confirmed);
        assert_eq!(f.cutoff(), c);
        assert!(!f.should_alert(b"x", f32::NAN));
    }
}
