use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};

/// Outcome of a single check on the diagnostics page.
///
/// `Unknown` exists so that the UI can tell "we looked and it is fine" apart
/// from "we could not look". Showing green for the second case is the kind of
/// lie this program must never tell.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CheckResult {
    Pass { detail: String },
    Fail { detail: String },
    Warn { detail: String },
    Unknown { detail: String },
}

impl CheckResult {
    pub fn pass(detail: impl Into<String>) -> Self {
        CheckResult::Pass {
            detail: detail.into(),
        }
    }
    pub fn fail(detail: impl Into<String>) -> Self {
        CheckResult::Fail {
            detail: detail.into(),
        }
    }
    pub fn warn(detail: impl Into<String>) -> Self {
        CheckResult::Warn {
            detail: detail.into(),
        }
    }
    pub fn unknown(detail: impl Into<String>) -> Self {
        CheckResult::Unknown {
            detail: detail.into(),
        }
    }

    pub fn is_pass(&self) -> bool {
        matches!(self, CheckResult::Pass { .. })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsReport {
    pub generated_at_ms: u64,
    pub public_ipv4: Option<Ipv4Addr>,
    pub public_ipv6: Option<Ipv6Addr>,
    /// The address the profile points at, so the UI can compare it with the
    /// observed public address without having to know the profile.
    pub expected_exit_ip: Option<String>,
    pub checks: Vec<(String, CheckResult)>,
}

impl DiagnosticsReport {
    pub fn push(&mut self, name: impl Into<String>, result: CheckResult) {
        self.checks.push((name.into(), result));
    }

    /// True only when every check actually passed. An `Unknown` is not a pass.
    pub fn all_clear(&self) -> bool {
        !self.checks.is_empty() && self.checks.iter().all(|(_, r)| r.is_pass())
    }

    pub fn failures(&self) -> impl Iterator<Item = &(String, CheckResult)> {
        self.checks
            .iter()
            .filter(|(_, r)| matches!(r, CheckResult::Fail { .. }))
    }
}

/// Live counters shown on the dashboard.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrafficStats {
    pub uplink_bytes: u64,
    pub downlink_bytes: u64,
    pub uplink_bps: u64,
    pub downlink_bps: u64,
    pub connected_since_ms: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_does_not_count_as_clear() {
        let mut r = DiagnosticsReport::default();
        r.push("DNS", CheckResult::pass("через туннель"));
        r.push("IPv6", CheckResult::unknown("проверка не выполнялась"));
        assert!(!r.all_clear());
    }

    #[test]
    fn empty_report_is_not_clear() {
        assert!(!DiagnosticsReport::default().all_clear());
    }

    #[test]
    fn all_pass_is_clear() {
        let mut r = DiagnosticsReport::default();
        r.push("DNS", CheckResult::pass("через туннель"));
        r.push("IPv6", CheckResult::pass("заблокирован"));
        assert!(r.all_clear());
        assert_eq!(r.failures().count(), 0);
    }
}
