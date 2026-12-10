//! `provably-fast compare`
//!
//! Reports descriptive timing data for two fully retained, independently
//! re-verified campaign sides. It never applies a promotion threshold and
//! never emits `PROMOTED` or `VALID_BUT_NOT_PROMOTED`; `promote` remains the
//! sole command that decides whether a candidate advances.

use std::path::Path;

use provably_fast_replay::{
    load_baseline_source, EvaluationRecord, ExecutableStore, PromotionContext,
};

use crate::commands::verification::{load_verified_matched_experiment, MatchedExperimentLoad};
use crate::config::RecoveryCampaign;
use crate::error::CliError;
use crate::exit::ExitCode;
use crate::ledger::Ledger;
use crate::output::{Field, Report};

pub fn run(config_path: &Path, max_spread_bps: u32) -> Result<Report, CliError> {
    if !(1..=10_000).contains(&max_spread_bps) {
        return Err(CliError::InvalidArgument(
            "--max-spread-bps must be between 1 and 10000",
        ));
    }
    let campaign = RecoveryCampaign::load(config_path)?;
    let ledger = Ledger::open(&campaign.ledger_root)?;
    let store = ExecutableStore::open(&campaign.executable_store_root)?;
    let base_source = load_baseline_source(&campaign.baseline_root)?;
    let authorization = ledger.load_authorization(&campaign.authorization)?;
    let context = PromotionContext {
        store: &store,
        authorization: &authorization,
        base_source: &base_source,
    };
    let experiment = match load_verified_matched_experiment(
        &campaign,
        &campaign.authorization,
        &ledger,
        &context,
    )? {
        MatchedExperimentLoad::Verified(experiment) => experiment,
        MatchedExperimentLoad::Blocked(blocked) => {
            return Ok(blocked_report(
                blocked.exit,
                &blocked.reason,
                blocked.side,
                blocked.ordinal,
            ));
        }
    };
    let baseline = experiment.baseline();
    let candidate = experiment.candidate();

    let baseline_times = elapsed_times(baseline);
    let candidate_times = elapsed_times(candidate);
    let baseline_median = median(&baseline_times);
    let candidate_median = median(&candidate_times);
    let baseline_spread = spread_bps(&baseline_times);
    let candidate_spread = spread_bps(&candidate_times);
    let ratio_is_qualified = qualifies_for_ratio(baseline_spread, candidate_spread, max_spread_bps);

    let mut fields = vec![
        ("baseline_count", Field::U32(baseline.len() as u32)),
        ("candidate_count", Field::U32(candidate.len() as u32)),
        (
            "baseline_elapsed_ns",
            Field::List(baseline_times.iter().map(u64::to_string).collect()),
        ),
        (
            "candidate_elapsed_ns",
            Field::List(candidate_times.iter().map(u64::to_string).collect()),
        ),
        ("baseline_median_ns", Field::U64(baseline_median)),
        ("candidate_median_ns", Field::U64(candidate_median)),
        (
            "baseline_spread_bps",
            Field::Str(spread_label(baseline_spread)),
        ),
        (
            "candidate_spread_bps",
            Field::Str(spread_label(candidate_spread)),
        ),
        ("declared_max_spread_bps", Field::U32(max_spread_bps)),
        (
            "ratio_status",
            Field::Str(
                if ratio_is_qualified {
                    "QUALIFIED"
                } else {
                    "WITHHELD_UNSTABLE"
                }
                .into(),
            ),
        ),
    ];
    if ratio_is_qualified {
        fields.push((
            "median_speedup_x",
            Field::Str(decimal_ratio(baseline_median, candidate_median)),
        ));
    }

    Ok(Report {
        command: "compare",
        exit: ExitCode::Success,
        reason_code: None,
        fields,
    })
}

fn blocked_report(exit: ExitCode, reason: &str, side: &str, ordinal: u32) -> Report {
    Report {
        command: "compare",
        exit,
        reason_code: Some(reason.to_owned()),
        fields: vec![
            ("blocked_side", Field::Str(side.to_owned())),
            ("attempt_ordinal", Field::U32(ordinal)),
        ],
    }
}

fn elapsed_times(records: &[EvaluationRecord]) -> Vec<u64> {
    records
        .iter()
        .map(|record| record.attempt.elapsed_ns)
        .collect()
}

fn median(values: &[u64]) -> u64 {
    let mut values = values.to_vec();
    values.sort_unstable();
    values[values.len() / 2]
}

fn spread_bps(values: &[u64]) -> Option<u64> {
    let median = median(values);
    if median == 0 {
        return None;
    }
    let (minimum, maximum) = values
        .iter()
        .fold((u64::MAX, 0_u64), |(minimum, maximum), value| {
            (minimum.min(*value), maximum.max(*value))
        });
    u64::try_from((u128::from(maximum.saturating_sub(minimum)) * 10_000) / u128::from(median)).ok()
}

fn spread_label(spread: Option<u64>) -> String {
    spread
        .map(|value| value.to_string())
        .unwrap_or_else(|| "undefined".into())
}

fn qualifies_for_ratio(
    baseline_spread: Option<u64>,
    candidate_spread: Option<u64>,
    max_spread_bps: u32,
) -> bool {
    baseline_spread
        .zip(candidate_spread)
        .is_some_and(|(baseline, candidate)| {
            baseline <= u64::from(max_spread_bps) && candidate <= u64::from(max_spread_bps)
        })
}

fn decimal_ratio(numerator: u64, denominator: u64) -> String {
    if denominator == 0 {
        return "undefined".into();
    }
    let scaled = u128::from(numerator) * 10_000 / u128::from(denominator);
    format!("{}.{:04}", scaled / 10_000, scaled % 10_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptive_statistics_are_deterministic_and_use_the_upper_median() {
        assert_eq!(median(&[30, 10, 20]), 20);
        assert_eq!(median(&[10, 20, 30, 40]), 30);
        assert_eq!(spread_bps(&[10, 20, 30]), Some(10000));
        assert_eq!(spread_bps(&[0, 0, 0]), None);
        assert_eq!(decimal_ratio(200, 125), "1.6000");
        assert_eq!(decimal_ratio(1, 0), "undefined");
    }

    #[test]
    fn an_invalid_spread_bound_is_refused_before_config_loading() {
        let error = run(Path::new("does-not-exist"), 0).unwrap_err();
        assert!(matches!(error, CliError::InvalidArgument(_)));
    }

    #[test]
    fn a_ratio_is_withheld_when_either_side_is_unstable_or_undefined() {
        assert!(qualifies_for_ratio(Some(250), Some(500), 500));
        assert!(!qualifies_for_ratio(Some(501), Some(500), 500));
        assert!(!qualifies_for_ratio(Some(500), Some(501), 500));
        assert!(!qualifies_for_ratio(None, Some(1), 500));
    }
}
