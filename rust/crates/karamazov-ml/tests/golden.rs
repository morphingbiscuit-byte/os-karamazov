//! Parity with the Python reference trainer, plus rejection of tampered models.
//!
//! Fixtures come from `rust/tools/gen_golden.py`. Scores are compared as float32 bit patterns
//! with a small ulp tolerance: Python and Rust may differ by libm `pow` and `exp` rounding.

use karamazov_ml::{LoadError, Model};
use std::collections::HashMap;
use std::path::PathBuf;

const MAX_ULPS: u32 = 4;

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden")
}

fn ulp_diff(a: f32, b: f32) -> u32 {
    // Map float bit patterns onto a monotonic integer line.
    let key = |x: f32| {
        let b = x.to_bits() as i32;
        if b < 0 {
            i32::MIN.wrapping_sub(b)
        } else {
            b
        }
    };
    (key(a) as i64 - key(b) as i64).unsigned_abs() as u32
}

fn hex32(s: &str) -> u32 {
    u32::from_str_radix(s, 16).expect("hex32")
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn scores_match_python_reference() {
    let text = std::fs::read_to_string(dir().join("golden.txt")).expect("golden.txt");
    let mut current: Option<Model> = None;
    let (mut vectors, mut worst) = (0usize, 0u32);
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        match f[0] {
            "model" => {
                current = Some(Model::from_file(dir().join(f[1])).expect("golden model loads"));
            }
            "vec" => {
                let model = current.as_ref().expect("model line first");
                let mut x = [0f32; 16];
                for (i, v) in x.iter_mut().enumerate() {
                    *v = f32::from_bits(hex32(f[1 + i]));
                }
                let want_if = f32::from_bits(hex32(f[17]));
                let want_gb = f32::from_bits(hex32(f[18]));
                let got_if = model.score_iforest(&x);
                let got_gb = model.score_gbdt(&x);
                let (d1, d2) = (ulp_diff(got_if, want_if), ulp_diff(got_gb, want_gb));
                worst = worst.max(d1).max(d2);
                assert!(
                    d1 <= MAX_ULPS,
                    "iforest {got_if} vs {want_if} ({d1} ulps) for {x:?}"
                );
                assert!(d2 <= MAX_ULPS, "gbdt {got_gb} vs {want_gb} ({d2} ulps) for {x:?}");
                vectors += 1;
            }
            _ => {}
        }
    }
    assert!(vectors > 500, "expected many golden vectors, got {vectors}");
    eprintln!("{vectors} vectors, worst error {worst} ulps");
}

fn expected_error(name: &str) -> LoadError {
    match name {
        "flip_payload_bit_no_reseal" | "flip_header_bit_no_reseal" => LoadError::Checksum,
        "bad_magic" => LoadError::Magic,
        "version_2" => LoadError::Version,
        "flags_1" => LoadError::Flags,
        "features_17" => LoadError::NumFeatures,
        "iforest_trees_0" | "iforest_trees_65" | "iforest_nodes_510" => LoadError::IforestDims,
        "gbdt_trees_0" | "gbdt_nodes_64" => LoadError::GbdtDims,
        "c_norm_zero" | "c_norm_nan" | "base_score_inf" => LoadError::HeaderFloat,
        "payload_size_plus_16" => LoadError::PayloadSize,
        "reserved_nonzero" => LoadError::Reserved,
        "threshold_nan" | "leaf_value_inf" => LoadError::NonFinite,
        "iforest_negative_leaf" => LoadError::NegativePath,
        "feature_16" | "feature_minus_2" => LoadError::BadFeature,
        "left_out_of_range" | "left_negative" => LoadError::BadChild,
        "child_self_loop" | "children_equal" => LoadError::ChildLoop,
        "cycle_to_root" => LoadError::Cycle,
        "gbdt_leaf_with_children" => LoadError::LeafHasChildren,
        other => panic!("no expected error for {other}"),
    }
}

fn sha256(data: &[u8]) -> [u8; 32] {
    karamazov_ml::sha256(data)
}

#[test]
fn tampered_models_are_rejected() {
    let text = std::fs::read_to_string(dir().join("golden.txt")).expect("golden.txt");
    let mut cache: HashMap<String, Vec<u8>> = HashMap::new();
    let mut seen = 0;
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f[0] != "reject" {
            continue;
        }
        let raw = cache
            .entry(f[2].to_string())
            .or_insert_with(|| std::fs::read(dir().join(f[2])).expect("model file"))
            .clone();
        let mut b = raw;
        for patch in f[4].split(',') {
            let (off, data) = patch.split_once(':').expect("patch");
            let off: usize = off.parse().expect("offset");
            let data = unhex(data);
            b[off..off + data.len()].copy_from_slice(&data);
        }
        if f[3] == "1" {
            let mut covered = b[..48].to_vec();
            covered.extend_from_slice(&b[80..]);
            let digest = sha256(&covered);
            b[48..80].copy_from_slice(&digest);
        }
        let got = Model::from_bytes(&b).err();
        assert_eq!(got, Some(expected_error(f[1])), "case {}", f[1]);
        seen += 1;
    }
    assert!(seen >= 25, "expected the full reject set, got {seen}");
}

#[test]
fn size_and_truncation_limits() {
    let raw = std::fs::read(dir().join("single.karamazovml")).unwrap();
    assert!(Model::from_bytes(&raw).is_ok());
    assert_eq!(Model::from_bytes(&raw[..79]).err(), Some(LoadError::Length));
    assert_eq!(Model::from_bytes(&[]).err(), Some(LoadError::Length));
    assert_eq!(
        Model::from_bytes(&raw[..raw.len() - 1]).err(),
        Some(LoadError::PayloadSize)
    );
    let mut longer = raw.clone();
    longer.push(0);
    assert_eq!(Model::from_bytes(&longer).err(), Some(LoadError::PayloadSize));
    let huge = vec![0u8; 2 * 1024 * 1024 + 1];
    assert_eq!(Model::from_bytes(&huge).err(), Some(LoadError::Length));
    assert_eq!(
        Model::from_file(dir().join("missing.karamazovml")).err(),
        Some(LoadError::Io)
    );
}

#[test]
fn scores_stay_in_unit_interval_for_extremes() {
    let m = Model::from_file(dir().join("factory.karamazovml")).unwrap();
    for v in [
        f32::NAN,
        f32::INFINITY,
        f32::NEG_INFINITY,
        f32::MAX,
        f32::MIN,
        0.0,
        -0.0,
    ] {
        let x = [v; 16];
        let (a, b) = (m.score_iforest(&x), m.score_gbdt(&x));
        assert!(
            (0.0..=1.0).contains(&a) && (0.0..=1.0).contains(&b),
            "{v}: {a} {b}"
        );
    }
}
