use nanda_earned_scope::stats::{Sample, weight};
use serde::Deserialize;
#[derive(Deserialize)]
struct Corpus {
    cases: Vec<Case>,
}
#[derive(Deserialize)]
struct Case {
    name: String,
    samples: Vec<(u16, bool)>,
    weight: f64,
}
#[test]
fn selected_confidence_profile_matches_pinned_python_371_artifacts() {
    let corpus: Corpus = serde_json::from_str(include_str!("reference/calibration.json")).unwrap();
    for case in corpus.cases {
        let samples: Vec<_> = case
            .samples
            .iter()
            .map(|&(confidence_bps, correct)| Sample {
                confidence_bps,
                correct,
            })
            .collect();
        assert!(
            (weight(&samples) - case.weight).abs() < 1e-10,
            "{}",
            case.name
        );
    }
}
