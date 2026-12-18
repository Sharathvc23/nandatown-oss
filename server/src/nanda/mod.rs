//! Optional NANDA features in the existing control-plane process.

pub mod actions;
pub mod delegation;
pub mod disclosure;
pub mod earned_scope;
pub mod locp;

use axum::Router;
use nanda_task_evidence::bindings::OperatorBindings;

use crate::state::AppState;

/// Mount configured task evidence. No configuration leaves the feature absent.
/// A malformed configured value leaves authenticated feature routes unavailable.
pub fn mount(state: &AppState) -> Router<AppState> {
    let evidence = match std::env::var("NANDA_EVIDENCE_BINDINGS") {
        Err(std::env::VarError::NotPresent) => Router::new(),
        Err(_) => crate::agent_state::nanda_bridge::router(state, Err("binding_configuration")),
        Ok(raw) => crate::agent_state::nanda_bridge::router(
            state,
            OperatorBindings::from_operator_json(raw.as_bytes()),
        ),
    };
    match actions::from_env(state.db.clone(), state.config.flow_timeout_secs as i64) {
        Some(gate) => evidence.merge(with_action_gate(state, gate)),
        None => evidence,
    }
}

/// Compose the same native routes with explicit operator-controlled public pins.
///
/// This is an application-assembly interface, not request authentication or key
/// enrollment. Every request still goes through the existing state-token and
/// peer/agent budget middleware. It also permits isolated integration tests
/// without modifying the process environment.
pub fn with_operator_bindings(state: &AppState, bindings: OperatorBindings) -> Router<AppState> {
    crate::agent_state::nanda_bridge::router(state, Ok(bindings))
}

/// Trusted application assembly, still using native user/state-token middleware.
pub fn with_action_gate(
    state: &AppState,
    gate: std::sync::Arc<actions::NativeGate>,
) -> Router<AppState> {
    actions::router(state, gate.clone())
        .merge(crate::agent_state::nanda_bridge::broker_router(state, gate))
}
