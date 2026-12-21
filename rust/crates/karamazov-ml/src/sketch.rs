//! Fixed-memory sketches for per-flow and per-source telemetry (phase 6).
//!
//! `CountMin` answers "how often have I seen this key" and `Hll` answers "how many distinct keys".
//! Both use constant memory whatever the traffic, so a scan or a flood cannot grow them.

/// 64-bit mix (splitmix64 finalizer) used to derive row hashes from one key hash.
fn mix(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Hash bytes with a per-instance salt (FNV-1a folded through `mix`). Keys stay as hashes, never raw.
pub fn hash_key(salt: u64, key: &[u8]) -> u64 {
    let mut h = 0xCBF2_9CE4_8422_2325u64 ^ salt;
    for &b in key {
        h = (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3);
    }
    mix(h)
}

/// Count-min sketch, 4 rows. `cols` is rounded up to a power of two. Counts saturate.
#[derive(Debug, Clone)]
pub struct CountMin {
    cols: usize,
    cells: Vec<u32>,
}

const ROWS: usize = 4;

impl CountMin {
    pub fn new(cols: usize) -> Self {
        let cols = cols.max(16).next_power_of_two();
        CountMin {
            cols,
            cells: vec![0; ROWS * cols],
        }
    }

    fn slot(&self, row: usize, h: u64) -> usize {
        row * self.cols + (mix(h.wrapping_add(row as u64 * 0x9E37_79B9)) as usize & (self.cols - 1))
    }

    pub fn add(&mut self, h: u64, n: u32) {
        for r in 0..ROWS {
            let i = self.slot(r, h);
            self.cells[i] = self.cells[i].saturating_add(n);
        }
    }

    /// Never below the true count; above it only through collisions.
    pub fn estimate(&self, h: u64) -> u32 {
        (0..ROWS).map(|r| self.cells[self.slot(r, h)]).min().unwrap_or(0)
    }

    /// Halve every cell, so old traffic fades. Call once per window.
    pub fn decay(&mut self) {
        for c in &mut self.cells {
            *c >>= 1;
        }
    }

    pub fn memory_bytes(&self) -> usize {
        self.cells.len() * 4
    }
}

/// HyperLogLog with 2^P registers (P = 8, about 6.5% standard error, 256 bytes).
#[derive(Debug, Clone)]
pub struct Hll {
    regs: [u8; Self::M],
}

impl Default for Hll {
    fn default() -> Self {
        Hll { regs: [0; Self::M] }
    }
}

impl Hll {
    const P: u32 = 8;
    const M: usize = 1 << Self::P;

    pub fn add(&mut self, h: u64) {
        let h = mix(h);
        let idx = (h >> (64 - Self::P)) as usize;
        let rest = (h << Self::P) | (1 << (Self::P - 1));
        let rank = rest.leading_zeros() as u8 + 1;
        if rank > self.regs[idx] {
            self.regs[idx] = rank;
        }
    }

    pub fn estimate(&self) -> f64 {
        let m = Self::M as f64;
        let alpha = 0.7213 / (1.0 + 1.079 / m);
        let sum: f64 = self.regs.iter().map(|&r| 2f64.powi(-(r as i32))).sum();
        let raw = alpha * m * m / sum;
        let zeros = self.regs.iter().filter(|&&r| r == 0).count();
        if raw <= 2.5 * m && zeros > 0 {
            m * (m / zeros as f64).ln() // small-range correction
        } else {
            raw
        }
    }

    pub fn clear(&mut self) {
        self.regs = [0; Self::M];
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn count_min_never_undercounts() {
        let mut cm = CountMin::new(256);
        for k in 0..500u32 {
            cm.add(hash_key(1, &k.to_le_bytes()), k % 7 + 1);
        }
        for k in 0..500u32 {
            assert!(cm.estimate(hash_key(1, &k.to_le_bytes())) > k % 7);
        }
        let before = cm.estimate(hash_key(1, &3u32.to_le_bytes()));
        cm.decay();
        assert!(cm.estimate(hash_key(1, &3u32.to_le_bytes())) <= before / 2 + 1);
        assert_eq!(cm.memory_bytes(), 4 * 256 * 4);
    }

    #[test]
    fn hll_is_close_for_small_and_large_sets() {
        for &n in &[10usize, 100, 1000, 20000] {
            let mut h = Hll::default();
            for k in 0..n as u32 {
                h.add(hash_key(9, &k.to_le_bytes()));
            }
            let est = h.estimate();
            assert!((est - n as f64).abs() / n as f64 <= 0.25, "n={n} est={est}");
        }
    }

    #[test]
    fn hll_ignores_repeats() {
        let mut h = Hll::default();
        for _ in 0..10_000 {
            h.add(hash_key(9, b"same"));
        }
        assert!(h.estimate() < 2.0);
    }
}
