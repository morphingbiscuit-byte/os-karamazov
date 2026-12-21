//! Phase 3: turn raw per-flow counters into the 16 normalized features the models expect.
//!
//! The order and meaning match `FLOW_FEATURE_NAMES` in `train_karamazov_ml.py`. Every output is a
//! finite value in [0, 1]; a missing or hostile input (NaN, infinity, zero duration) yields a
//! neutral value instead of a panic or a poisoned vector. No allocation happens here.

use crate::model::NUM_FEATURES;

pub const FLOW_FEATURE_NAMES: [&str; NUM_FEATURES] = [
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
];

/// What the capture layer knows about one flow. Fields it cannot fill stay at their default.
#[derive(Debug, Clone, Copy, Default)]
pub struct FlowRecord {
    pub pkts_out: u64,
    pub pkts_in: u64,
    pub bytes_out: u64,
    pub bytes_in: u64,
    pub duration_ms: u32,
    pub syn: u32,
    pub rst_fin: u32,
    /// Shannon entropy of the payload sample, bits per byte (0 to 8). `None` when not sampled.
    pub payload_entropy_bits: Option<f32>,
    /// Coefficient of variation of inter-arrival times. `None` when fewer than 3 packets.
    pub iat_cv: Option<f32>,
    /// 0 for a destination port this source uses often, 1 for one it has never used.
    pub dst_port_novelty: f32,
    pub unique_dst_ports: f32,
    pub unique_dst_ips: f32,
    pub dns_qname_entropy_bits: Option<f32>,
    pub dns_nxdomain: bool,
    pub ja4_rare: f32,
    pub sni_host_mismatch: bool,
    pub ndpi_risk: f32,
}

/// Reference values that map raw rates and counts onto [0, 1]. They are per-site settings.
#[derive(Debug, Clone, Copy)]
pub struct Norms {
    pub pkts_per_sec: f32,
    pub bytes_per_sec: f32,
    pub max_pkt_bytes: f32,
    pub ports: f32,
    pub ips: f32,
    pub exfil_bytes: f32,
}

impl Default for Norms {
    fn default() -> Self {
        Norms {
            pkts_per_sec: 2000.0,
            bytes_per_sec: 1_000_000.0,
            max_pkt_bytes: 1500.0,
            ports: 256.0,
            ips: 256.0,
            exfil_bytes: 50_000_000.0,
        }
    }
}

fn unit(x: f32) -> f32 {
    if x.is_finite() {
        x.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

fn ratio(num: f32, den: f32) -> f32 {
    if den > 0.0 {
        unit(num / den)
    } else {
        0.0
    }
}

impl FlowRecord {
    /// Neutral stand-ins for unmeasured fields follow the Python default vector, so a flow with
    /// little telemetry scores as ordinary instead of unusual.
    pub fn features(&self, n: &Norms) -> [f32; NUM_FEATURES] {
        let pkts = self.pkts_out as f32 + self.pkts_in as f32;
        let bytes = self.bytes_out as f32 + self.bytes_in as f32;
        let secs = (self.duration_ms.max(1)) as f32 / 1000.0;
        [
            ratio(pkts / secs, n.pkts_per_sec),
            ratio(bytes / secs, n.bytes_per_sec).max(ratio(self.bytes_out as f32, n.exfil_bytes)),
            if pkts > 0.0 {
                ratio(bytes / pkts, n.max_pkt_bytes)
            } else {
                0.40
            },
            self.payload_entropy_bits.map_or(0.45, |e| unit(e / 8.0)),
            ratio(self.bytes_out as f32, bytes),
            self.iat_cv.map_or(0.55, |c| unit(c / 3.0)),
            ratio(self.syn as f32, pkts),
            ratio(self.rst_fin as f32, pkts),
            unit(self.dst_port_novelty),
            ratio(self.unique_dst_ports, n.ports),
            ratio(self.unique_dst_ips, n.ips),
            self.dns_qname_entropy_bits.map_or(0.30, |e| unit(e / 5.0)),
            if self.dns_nxdomain { 0.90 } else { 0.03 },
            unit(self.ja4_rare),
            if self.sni_host_mismatch { 1.0 } else { 0.0 },
            unit(self.ndpi_risk),
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huge_counters_saturate_instead_of_wrapping() {
        let r = FlowRecord {
            pkts_out: u64::MAX,
            pkts_in: 1,
            bytes_out: u64::MAX,
            bytes_in: 1,
            ..FlowRecord::default()
        };
        let f = r.features(&Norms::default());
        assert!(f.iter().all(|v| v.is_finite() && (0.0..=1.0).contains(v)));
        assert_eq!(f[0], 1.0);
    }

    #[test]
    fn empty_record_is_neutral_and_in_range() {
        let f = FlowRecord::default().features(&Norms::default());
        assert!(f.iter().all(|v| v.is_finite() && (0.0..=1.0).contains(v)));
        assert_eq!(f[2], 0.40);
        assert_eq!(f[14], 0.0);
    }

    #[test]
    fn hostile_values_cannot_escape_unit_range() {
        let r = FlowRecord {
            pkts_out: u64::MAX / 4,
            bytes_out: u64::MAX / 4,
            payload_entropy_bits: Some(f32::NAN),
            iat_cv: Some(f32::INFINITY),
            dst_port_novelty: -5.0,
            unique_dst_ports: f32::MAX,
            ndpi_risk: f32::NEG_INFINITY,
            ..Default::default()
        };
        let f = r.features(&Norms::default());
        assert!(
            f.iter().all(|v| v.is_finite() && (0.0..=1.0).contains(v)),
            "{f:?}"
        );
    }

    #[test]
    fn exfiltration_and_dns_signals_show_up() {
        let r = FlowRecord {
            pkts_out: 900,
            pkts_in: 100,
            bytes_out: 60_000_000,
            bytes_in: 10_000,
            duration_ms: 10_000,
            dns_nxdomain: true,
            sni_host_mismatch: true,
            ..Default::default()
        };
        let f = r.features(&Norms::default());
        assert_eq!(f[1], 1.0);
        assert!(f[4] > 0.99);
        assert_eq!(f[12], 0.90);
        assert_eq!(f[14], 1.0);
    }
}
