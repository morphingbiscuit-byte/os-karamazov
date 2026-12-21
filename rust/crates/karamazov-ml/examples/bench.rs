//! Latency and memory numbers for the scorers and the streaming detectors.
//!
//! `cargo run --release -p karamazov-ml --example bench`
//! Wall-clock timing on whatever machine runs it. The numbers are for comparing detectors on one
//! machine, not a statement about a router.

use std::hint::black_box;
use std::time::Instant;

use karamazov_ml::forest::{Aif, AifConfig, DiscIForest, OnlineIForest, StreamDetector, StreamingIForest};
use karamazov_ml::synth::Synth;
use karamazov_ml::Model;

fn per_op_ns(n: usize, mut f: impl FnMut()) -> f64 {
    let t = Instant::now();
    for _ in 0..n {
        f();
    }
    t.elapsed().as_nanos() as f64 / n as f64
}

fn main() {
    let mut s = Synth::new(5);
    let vecs: Vec<_> = (0..1024).map(|_| s.normal()).collect();

    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/factory.karamazovml");
    let m = Model::from_file(path).expect("golden model");
    let n = 2_000_000;
    let mut i = 0;
    let ns = per_op_ns(n, || {
        i = (i + 1) & 1023;
        black_box(m.score_iforest(black_box(&vecs[i])));
    });
    println!("file iforest score   {ns:>9.0} ns");
    let ns = per_op_ns(n, || {
        i = (i + 1) & 1023;
        black_box(m.score_gbdt(black_box(&vecs[i])));
    });
    println!("file gbdt score      {ns:>9.0} ns");

    let mut dets: Vec<Box<dyn StreamDetector>> = vec![
        Box::new(Aif::new(AifConfig::default())),
        Box::new(OnlineIForest::new(32, 512, 8, 8, 2)),
        Box::new(DiscIForest::new(32, 8, 512, 3)),
        Box::new(StreamingIForest::new(1024, 32, 64, 8, 4)),
    ];
    println!("\ndetector      score ns   update ns    bytes");
    for d in dets.iter_mut() {
        for v in vecs.iter().cycle().take(5000) {
            d.update(v);
        }
        let sc = per_op_ns(200_000, || {
            i = (i + 1) & 1023;
            black_box(d.score(black_box(&vecs[i])));
        });
        let up = per_op_ns(20_000, || {
            i = (i + 1) & 1023;
            d.update(black_box(&vecs[i]));
        });
        println!("{:<12} {sc:>9.0} {up:>11.0} {:>8}", d.name(), d.memory_bytes());
    }
}
