use serde::{Deserialize, Serialize};
use std::fmt;

use crate::error::{CoreError, Result};

/// Where the connection is right now.
///
/// `Failed` is a resting state after the retry budget ran out. It deliberately
/// keeps the lockdown in place: the tunnel is known to be down, so letting
/// traffic out would be exactly the leak this program exists to prevent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConnectionState {
    Disconnected,
    Connecting,
    Connected,
    Reconnecting { attempt: u32 },
    Disconnecting,
    Failed { reason: String },
}

impl ConnectionState {
    pub fn name(&self) -> &'static str {
        match self {
            ConnectionState::Disconnected => "disconnected",
            ConnectionState::Connecting => "connecting",
            ConnectionState::Connected => "connected",
            ConnectionState::Reconnecting { .. } => "reconnecting",
            ConnectionState::Disconnecting => "disconnecting",
            ConnectionState::Failed { .. } => "failed",
        }
    }

    pub fn is_settled(&self) -> bool {
        matches!(
            self,
            ConnectionState::Disconnected | ConnectionState::Connected | ConnectionState::Failed { .. }
        )
    }
}

impl fmt::Display for ConnectionState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// What the orchestrator asked the machine to do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Transition {
    /// The user pressed Connect.
    Connect,
    /// The tunnel came up and passed its first health check.
    HealthConfirmed,
    /// A health check failed, the engine died or the network changed.
    TunnelLost,
    /// A reconnection attempt is starting.
    RetryAttempt(u32),
    /// The retry budget is exhausted.
    GiveUp(String),
    /// The user pressed Disconnect.
    Disconnect,
    /// Teardown finished.
    TeardownComplete,
}

/// Guards the state graph and, more importantly, the lockdown invariant.
///
/// The one rule this type exists to enforce: the firewall lockdown may only be
/// lifted on the way into `Disconnected`, and only when strict mode is off.
/// Every other state — including every failure state — keeps it engaged.
#[derive(Clone, Debug)]
pub struct StateMachine {
    state: ConnectionState,
    strict: bool,
}

impl StateMachine {
    pub fn new(strict: bool) -> Self {
        Self {
            state: ConnectionState::Disconnected,
            strict,
        }
    }

    /// Rebuilds the machine from state persisted across a service restart.
    pub fn restored(state: ConnectionState, strict: bool) -> Self {
        Self { state, strict }
    }

    pub fn state(&self) -> &ConnectionState {
        &self.state
    }

    pub fn strict(&self) -> bool {
        self.strict
    }

    pub fn set_strict(&mut self, strict: bool) {
        self.strict = strict;
    }

    /// Whether the OS-level block must be in place for the current state.
    pub fn lockdown_required(&self) -> bool {
        lockdown_required(&self.state, self.strict)
    }

    pub fn apply(&mut self, transition: Transition) -> Result<&ConnectionState> {
        use ConnectionState as S;
        use Transition as T;

        let next = match (&self.state, &transition) {
            (S::Disconnected | S::Failed { .. }, T::Connect) => S::Connecting,

            (S::Connecting | S::Reconnecting { .. }, T::HealthConfirmed) => S::Connected,

            (S::Connected | S::Connecting, T::TunnelLost) => S::Reconnecting { attempt: 1 },
            // A retry that fails simply stays in Reconnecting; the attempt
            // counter advances through RetryAttempt.
            (S::Reconnecting { attempt }, T::TunnelLost) => S::Reconnecting { attempt: *attempt },

            (S::Connecting | S::Connected | S::Reconnecting { .. }, T::RetryAttempt(n)) => {
                S::Reconnecting { attempt: *n }
            }

            (S::Connecting | S::Connected | S::Reconnecting { .. }, T::GiveUp(reason)) => S::Failed {
                reason: reason.clone(),
            },

            (
                S::Connecting | S::Connected | S::Reconnecting { .. } | S::Failed { .. },
                T::Disconnect,
            ) => S::Disconnecting,

            (S::Disconnecting, T::TeardownComplete) => S::Disconnected,

            // Idempotent requests are accepted so that a repeated click or a
            // duplicated IPC message cannot wedge the machine.
            (S::Disconnected, T::Disconnect) => S::Disconnected,
            (S::Connected, T::Connect) => S::Connected,

            (from, to) => {
                return Err(CoreError::IllegalTransition {
                    from: from.name().to_string(),
                    to: format!("{to:?}"),
                })
            }
        };

        self.state = next;
        Ok(&self.state)
    }
}

/// Free function so that the service can ask the question about a state it has
/// not committed to yet, for example while reconciling after a crash.
pub fn lockdown_required(state: &ConnectionState, strict: bool) -> bool {
    match state {
        // Strict mode is the whole point: with no tunnel, nothing goes out.
        ConnectionState::Disconnected => strict,
        // Everything else means a tunnel is wanted but not proven, so the
        // block stays on regardless of the mode.
        _ => true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn happy_path() {
        let mut m = StateMachine::new(true);
        assert_eq!(*m.state(), ConnectionState::Disconnected);
        m.apply(Transition::Connect).unwrap();
        assert_eq!(*m.state(), ConnectionState::Connecting);
        m.apply(Transition::HealthConfirmed).unwrap();
        assert_eq!(*m.state(), ConnectionState::Connected);
        m.apply(Transition::Disconnect).unwrap();
        m.apply(Transition::TeardownComplete).unwrap();
        assert_eq!(*m.state(), ConnectionState::Disconnected);
    }

    #[test]
    fn loss_leads_to_reconnecting_then_failed() {
        let mut m = StateMachine::new(false);
        m.apply(Transition::Connect).unwrap();
        m.apply(Transition::HealthConfirmed).unwrap();
        m.apply(Transition::TunnelLost).unwrap();
        assert_eq!(*m.state(), ConnectionState::Reconnecting { attempt: 1 });
        m.apply(Transition::RetryAttempt(2)).unwrap();
        assert_eq!(*m.state(), ConnectionState::Reconnecting { attempt: 2 });
        m.apply(Transition::GiveUp("сервер недоступен".into())).unwrap();
        assert!(matches!(m.state(), ConnectionState::Failed { .. }));
    }

    /// The invariant the whole product rests on.
    #[test]
    fn lockdown_holds_in_every_state_but_disconnected() {
        for strict in [true, false] {
            for state in [
                ConnectionState::Connecting,
                ConnectionState::Connected,
                ConnectionState::Reconnecting { attempt: 7 },
                ConnectionState::Disconnecting,
                ConnectionState::Failed { reason: "x".into() },
            ] {
                assert!(
                    lockdown_required(&state, strict),
                    "состояние {state} без блокировки при strict={strict}"
                );
            }
        }
    }

    #[test]
    fn disconnected_follows_strict_mode() {
        assert!(lockdown_required(&ConnectionState::Disconnected, true));
        assert!(!lockdown_required(&ConnectionState::Disconnected, false));
    }

    /// Walks the whole graph from every reachable state and asserts that no
    /// sequence of transitions can reach a state where the lockdown would be
    /// dropped while a tunnel is still expected.
    #[test]
    fn no_transition_sequence_drops_protection_early() {
        let transitions = [
            Transition::Connect,
            Transition::HealthConfirmed,
            Transition::TunnelLost,
            Transition::RetryAttempt(3),
            Transition::GiveUp("нет связи".into()),
            Transition::Disconnect,
            Transition::TeardownComplete,
        ];

        let mut seen = vec![ConnectionState::Disconnected];
        let mut queue = vec![ConnectionState::Disconnected];

        while let Some(state) = queue.pop() {
            for t in &transitions {
                let mut m = StateMachine::restored(state.clone(), true);
                if m.apply(t.clone()).is_err() {
                    continue;
                }
                let next = m.state().clone();
                // Strict mode: the only state without a lockdown is the one
                // the user reached by explicitly disabling strict mode.
                assert!(
                    lockdown_required(&next, true),
                    "strict-режим потерял защиту в состоянии {next}"
                );
                if !seen.contains(&next) {
                    seen.push(next.clone());
                    queue.push(next);
                }
            }
        }
        assert!(seen.len() >= 5, "граф обойдён не весь: {seen:?}");
    }

    #[test]
    fn illegal_transition_is_rejected() {
        let mut m = StateMachine::new(true);
        assert!(m.apply(Transition::HealthConfirmed).is_err());
        assert_eq!(*m.state(), ConnectionState::Disconnected);
    }

    #[test]
    fn repeated_clicks_are_harmless() {
        let mut m = StateMachine::new(true);
        m.apply(Transition::Disconnect).unwrap();
        assert_eq!(*m.state(), ConnectionState::Disconnected);
        m.apply(Transition::Connect).unwrap();
        m.apply(Transition::HealthConfirmed).unwrap();
        m.apply(Transition::Connect).unwrap();
        assert_eq!(*m.state(), ConnectionState::Connected);
    }
}
