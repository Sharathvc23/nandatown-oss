//! Bounded calibration port of nandatown #371 and one-sided Wilson intervals.
//! Calibration samples settle on planted decoys, never majority agreement.
use serde::{Deserialize, Serialize};

pub const Z: f64 = 1.644_853_626_951_472_2;
pub const TIER: f64 = 0.05;

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Sample {
    pub confidence_bps: u16,
    pub correct: bool,
}

pub fn weight(samples: &[Sample]) -> f64 {
    let samples = &samples[samples.len().saturating_sub(200)..];
    if samples.len() < 10 {
        return 0.1;
    }
    let mut bins = [(0.0_f64, 0.0_f64, 0.0_f64); 10];
    for sample in samples {
        let c = f64::from(sample.confidence_bps) / 10_000.0;
        let bin = ((c * 10.0) as usize).min(9);
        bins[bin].0 += 1.0;
        bins[bin].1 += c;
        bins[bin].2 += f64::from(sample.correct);
    }
    let n = samples.len() as f64;
    let dist = bins.map(|(n_bin, said, held)| {
        if n_bin == 0.0 {
            (0.0, 0.0, 0.0)
        } else {
            (n_bin / n, said / n_bin, held / n_bin)
        }
    });
    let ece = (dist.iter().map(|(w, c, a)| w * (c - a).abs()).sum::<f64>() * 1_000_000.0)
        .round_ties_even()
        / 1_000_000.0;
    let shrunk = (n * ece + 30.0 * 0.25) / (n + 30.0);
    let base = dist.iter().map(|(w, _, a)| w * a).sum::<f64>();
    let brier = dist
        .iter()
        .map(|(w, c, a)| w * (c - a).powi(2))
        .sum::<f64>()
        - dist
            .iter()
            .map(|(w, _, a)| w * (a - base).powi(2))
            .sum::<f64>()
        + base * (1.0 - base);
    ((1.0 - shrunk).max(0.1) * (1.0 - brier / 0.25).max(0.0).sqrt()).clamp(0.1, 1.0)
}

pub fn bounds(bad: usize, n: usize) -> (f64, f64) {
    if n == 0 {
        return (0.0, 1.0);
    }
    let n = n as f64;
    let p = bad as f64 / n;
    let z2 = Z * Z;
    let centre = p + z2 / (2.0 * n);
    let radius = Z * (p * (1.0 - p) / n + z2 / (4.0 * n * n)).sqrt();
    (
        (centre - radius) / (1.0 + z2 / n),
        (centre + radius) / (1.0 + z2 / n),
    )
}

pub fn cleared(bad: usize, n: usize, minimum: usize) -> bool {
    n >= minimum && bounds(bad, n).1 <= TIER
}
