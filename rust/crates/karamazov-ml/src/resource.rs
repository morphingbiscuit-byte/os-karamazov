//! Phase 9: hardware detection, resource budgets and the load controller.
//!
//! - 9A: [`HardwareProfile::detect`] reads core count and memory and [`Budget::for_profile`] turns
//!   them into model sizes. A small router gets a small model; it never gets a bigger one than the
//!   memory it can spare.
//! - 9B: [`Controller`] sheds ML work before anything on the forwarding path. Degrading is fast,
//!   recovering is slow, so a loaded box does not flap.
//! - 9C: [`CpuFeatures::detect`] reports what the CPU offers at run time. No SIMD kernel exists
//!   yet, so [`select_kernel`] always returns [`Kernel::Scalar`]. The probe and the selection hook
//!   are in place so a vector kernel can be added behind it without touching callers.

use crate::forest::AifConfig;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CpuFeatures {
    pub sse42: bool,
    pub avx2: bool,
    pub neon: bool,
}

impl CpuFeatures {
    pub fn detect() -> Self {
        #[allow(unused_mut)]
        let mut f = CpuFeatures::default();
        #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
        {
            f.sse42 = std::is_x86_feature_detected!("sse4.2");
            f.avx2 = std::is_x86_feature_detected!("avx2");
        }
        #[cfg(target_arch = "aarch64")]
        {
            f.neon = std::arch::is_aarch64_feature_detected!("neon");
        }
        f
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kernel {
    Scalar,
}

/// Pick the scoring kernel. Only the scalar one exists, whatever the CPU reports.
pub fn select_kernel(_features: &CpuFeatures) -> Kernel {
    Kernel::Scalar
}

#[derive(Debug, Clone)]
pub struct HardwareProfile {
    pub arch: &'static str,
    pub cores: usize,
    /// Total and available memory in KiB, when the OS exposes `/proc/meminfo`.
    pub mem_total_kib: Option<u64>,
    pub mem_available_kib: Option<u64>,
    pub cpu: CpuFeatures,
}

fn meminfo_field(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let rest = l.strip_prefix(key)?.strip_prefix(':')?;
        rest.split_whitespace().next()?.parse().ok()
    })
}

impl HardwareProfile {
    pub fn detect() -> Self {
        let info = std::fs::read_to_string("/proc/meminfo").ok();
        let field = |k| info.as_deref().and_then(|t| meminfo_field(t, k));
        HardwareProfile {
            arch: std::env::consts::ARCH,
            cores: std::thread::available_parallelism().map(|n| n.get()).unwrap_or(1),
            mem_total_kib: field("MemTotal"),
            mem_available_kib: field("MemAvailable"),
            cpu: CpuFeatures::detect(),
        }
    }

    /// Build a profile by hand, for tests and for operators who override detection.
    pub fn manual(cores: usize, mem_total_kib: Option<u64>) -> Self {
        HardwareProfile {
            arch: std::env::consts::ARCH,
            cores: cores.max(1),
            mem_total_kib,
            mem_available_kib: mem_total_kib,
            cpu: CpuFeatures::default(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tier {
    /// Under 128 MiB or unknown memory: the OpenWrt class.
    Tiny,
    Small,
    Medium,
    Large,
}

#[derive(Debug, Clone, Copy)]
pub struct Budget {
    pub tier: Tier,
    /// Ceiling for all ML state of one detector, in bytes.
    pub max_bytes: usize,
    pub aif: AifConfig,
}

impl Budget {
    pub fn for_profile(p: &HardwareProfile) -> Budget {
        let mib = p.mem_total_kib.map(|k| k / 1024);
        let tier = match mib {
            None => Tier::Tiny,
            Some(m) if m < 128 => Tier::Tiny,
            Some(m) if m < 512 => Tier::Small,
            Some(m) if m < 4096 => Tier::Medium,
            Some(_) => Tier::Large,
        };
        // Single-core boxes keep the work small whatever their memory.
        let tier = if p.cores < 2 { tier.min(Tier::Small) } else { tier };
        let (max_bytes, trees, subsample, window) = match tier {
            Tier::Tiny => (256 * 1024, 8, 32, 256),
            Tier::Small => (1024 * 1024, 16, 64, 512),
            Tier::Medium => (4 * 1024 * 1024, 32, 64, 2048),
            Tier::Large => (16 * 1024 * 1024, 64, 128, 8192),
        };
        Budget {
            tier,
            max_bytes,
            aif: AifConfig {
                trees,
                subsample,
                window,
                ..AifConfig::default()
            },
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mode {
    /// Scoring and learning on.
    Full,
    /// Scoring on, learning paused.
    Reduced,
    /// Scoring only for flows another detector already flagged.
    Minimal,
    /// ML off. Rules, signatures and forwarding are untouched.
    Off,
}

#[derive(Debug, Clone, Copy)]
pub struct Load {
    /// Whole-box CPU use, 0 to 100.
    pub cpu_pct: f32,
    /// Free memory as a share of total, 0 to 100.
    pub mem_free_pct: f32,
    /// True when the forwarding path reports queueing or drops.
    pub forwarding_pressure: bool,
}

/// Whole-box controller. Feed it one [`Load`] per sample interval.
#[derive(Debug, Clone)]
pub struct Controller {
    mode: Mode,
    calm: u32,
    recover_after: u32,
}

impl Controller {
    pub fn new(recover_after: u32) -> Self {
        Controller {
            mode: Mode::Full,
            calm: 0,
            recover_after: recover_after.max(1),
        }
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    fn wanted(l: &Load) -> Mode {
        if !(l.cpu_pct.is_finite() && l.mem_free_pct.is_finite()) {
            return Mode::Off;
        }
        if l.forwarding_pressure || l.mem_free_pct < 8.0 || l.cpu_pct > 95.0 {
            Mode::Off
        } else if l.mem_free_pct < 15.0 || l.cpu_pct > 85.0 {
            Mode::Minimal
        } else if l.mem_free_pct < 25.0 || l.cpu_pct > 70.0 {
            Mode::Reduced
        } else {
            Mode::Full
        }
    }

    pub fn observe(&mut self, l: &Load) -> Mode {
        let want = Self::wanted(l);
        if want > self.mode {
            self.mode = want;
            self.calm = 0;
        } else if want < self.mode {
            self.calm += 1;
            if self.calm >= self.recover_after {
                // Climb back one step at a time.
                self.mode = match self.mode {
                    Mode::Off => Mode::Minimal,
                    Mode::Minimal => Mode::Reduced,
                    _ => Mode::Full,
                };
                self.calm = 0;
            }
        } else {
            self.calm = 0;
        }
        self.mode
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CALM: Load = Load {
        cpu_pct: 10.0,
        mem_free_pct: 60.0,
        forwarding_pressure: false,
    };

    #[test]
    fn detection_returns_something_sane() {
        let p = HardwareProfile::detect();
        assert!(p.cores >= 1 && !p.arch.is_empty());
        assert_eq!(select_kernel(&p.cpu), Kernel::Scalar);
    }

    #[test]
    fn meminfo_parser() {
        let t = "MemTotal:       16384000 kB\nMemFree: 1 kB\nMemAvailable:   8000000 kB\n";
        assert_eq!(meminfo_field(t, "MemTotal"), Some(16_384_000));
        assert_eq!(meminfo_field(t, "MemAvailable"), Some(8_000_000));
        assert_eq!(meminfo_field(t, "Nope"), None);
    }

    #[test]
    fn budget_grows_with_memory_and_stays_small_on_one_core() {
        let tiny = Budget::for_profile(&HardwareProfile::manual(1, Some(64 * 1024)));
        let big = Budget::for_profile(&HardwareProfile::manual(8, Some(8 * 1024 * 1024)));
        let one_core_big = Budget::for_profile(&HardwareProfile::manual(1, Some(8 * 1024 * 1024)));
        let unknown = Budget::for_profile(&HardwareProfile::manual(4, None));
        assert!(tiny.max_bytes < big.max_bytes);
        assert_eq!(tiny.tier, Tier::Tiny);
        assert_eq!(unknown.tier, Tier::Tiny);
        assert_eq!(one_core_big.tier, Tier::Small);
        assert_eq!(big.tier, Tier::Large);
    }

    #[test]
    fn every_budget_fits_its_own_ceiling() {
        use crate::forest::{Aif, StreamDetector};
        use crate::synth::Synth;
        for (cores, kib) in [
            (1, 32 * 1024),
            (2, 256 * 1024),
            (4, 2 * 1024 * 1024),
            (8, 16 * 1024 * 1024),
        ] {
            let b = Budget::for_profile(&HardwareProfile::manual(cores, Some(kib)));
            let mut d = Aif::new(b.aif);
            let mut s = Synth::new(1);
            for _ in 0..(b.aif.window * 3) {
                d.update(&s.normal());
            }
            assert!(
                d.memory_bytes() <= b.max_bytes,
                "{:?}: {} > {}",
                b.tier,
                d.memory_bytes(),
                b.max_bytes
            );
        }
    }

    #[test]
    fn controller_sheds_fast_recovers_slowly_one_step_at_a_time() {
        let mut c = Controller::new(3);
        assert_eq!(c.observe(&CALM), Mode::Full);
        let hot = Load {
            forwarding_pressure: true,
            ..CALM
        };
        assert_eq!(c.observe(&hot), Mode::Off);
        assert_eq!(c.observe(&CALM), Mode::Off);
        assert_eq!(c.observe(&CALM), Mode::Off);
        assert_eq!(c.observe(&CALM), Mode::Minimal);
        for _ in 0..3 {
            c.observe(&CALM);
        }
        assert_eq!(c.mode(), Mode::Reduced);
        for _ in 0..3 {
            c.observe(&CALM);
        }
        assert_eq!(c.mode(), Mode::Full);
    }

    #[test]
    fn controller_does_not_flap_and_treats_nan_as_off() {
        let mut c = Controller::new(5);
        let busy = Load {
            cpu_pct: 90.0,
            ..CALM
        };
        c.observe(&busy);
        for i in 0..20 {
            let m = c.observe(if i % 2 == 0 { &CALM } else { &busy });
            assert_eq!(m, Mode::Minimal);
        }
        let bad = Load {
            cpu_pct: f32::NAN,
            ..CALM
        };
        assert_eq!(c.observe(&bad), Mode::Off);
    }
}
