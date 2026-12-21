//! Empirical comparison of the four streaming detectors on synthetic flows.
//!
//! Run `cargo test -p karamazov-ml --test compare --release -- --nocapture` for the table. The
//! assertions are loose floors for the primary detector, so a regression fails CI; the table is
//! what goes into the migration notes. Synthetic data only: see `synth.rs`.

use karamazov_ml::forest::{Aif, AifConfig, DiscIForest, OnlineIForest, StreamDetector, StreamingIForest};
use karamazov_ml::synth::{measure_auc, Synth};

struct Row {
    name: &'static str,
    pre: f64,
    after: f64,
    late: f64,
    fa_after: f64,
    fa_late: f64,
    bytes: usize,
}

fn run(mut d: Box<dyn StreamDetector>) -> Row {
    let mut s = Synth::new(77);
    for _ in 0..4000 {
        d.update(&s.normal());
    }
    let pre = measure_auc(d.as_ref(), &mut s, 400);
    // Alarm level: 99th percentile of normal scores before the drift.
    let mut sc: Vec<f32> = (0..1000).map(|_| d.score(&s.normal())).collect();
    sc.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let cut = sc[989];

    s.drift = 0.25;
    let after = measure_auc(d.as_ref(), &mut s, 400);
    let rate = |d: &dyn StreamDetector, s: &mut Synth| {
        (0..1000).filter(|_| d.score(&s.normal()) > cut).count() as f64 / 1000.0
    };
    let fa_after = rate(d.as_ref(), &mut s);
    for _ in 0..4000 {
        d.update(&s.normal());
    }
    let late = measure_auc(d.as_ref(), &mut s, 400);
    let fa_late = rate(d.as_ref(), &mut s);
    Row {
        name: d.name(),
        pre,
        after,
        late,
        fa_after,
        fa_late,
        bytes: d.memory_bytes(),
    }
}

#[test]
fn compare_detectors() {
    let rows = vec![
        run(Box::new(Aif::new(AifConfig::default()))),
        run(Box::new(OnlineIForest::new(32, 512, 8, 8, 2))),
        run(Box::new(DiscIForest::new(32, 8, 512, 3))),
        run(Box::new(StreamingIForest::new(1024, 32, 64, 8, 4))),
    ];
    println!("detector     AUC pre  AUC after  AUC late  false alarm after  false alarm late  bytes");
    for r in &rows {
        println!(
            "{:<12} {:>7.3} {:>9.3} {:>9.3} {:>17.3} {:>17.3} {:>8}",
            r.name, r.pre, r.after, r.late, r.fa_after, r.fa_late, r.bytes
        );
    }
    let aif = &rows[0];
    assert!(aif.pre > 0.9, "AIF pre-drift AUC {}", aif.pre);
    assert!(aif.late > 0.85, "AIF late AUC {}", aif.late);
    assert!(aif.fa_late < 0.1, "AIF late false alarm rate {}", aif.fa_late);
    assert!(aif.bytes < 1024 * 1024, "AIF memory {}", aif.bytes);
}
