//! The Track's test profile: the recipe a run follows.

use super::{Fields, FromValue, Map, Record, literal, object, str_list_map, str_map, text};
use crate::Error;
use crate::pyjson::{Int, Value};

literal! {
    /// `QuoteTask.kind`: the one task the Track runs.
    TaskKind { Quote = "quote" }
}

literal! {
    /// `Fault`: the failure a Track profile injects.
    Fault {
        None = "none",
        DropWakeup = "drop_wakeup",
        DuplicateDelivery = "duplicate_delivery",
        LostAck = "lost_ack",
        CrashAfterClaim = "crash_after_claim",
        ContextTruncation = "context_truncation",
        ToolError = "tool_error",
        CrashAmnesia = "crash_amnesia",
        CrashAmnesiaFreshIds = "crash_amnesia_fresh_ids",
    }
}

/// `QuoteTask`: a buyer asks a seller for `quantity` of `sku` at `unit_price_cents` each.
#[derive(Debug, Clone, PartialEq)]
pub struct QuoteTask {
    pub kind: TaskKind,
    pub sku: String,
    pub quantity: Int,
    pub unit_price_cents: Int,
    pub expected_total_cents: Int,
}

impl FromValue for QuoteTask {
    fn from_value(value: &Value) -> Result<Self, Error> {
        let f = Fields::of(Self::MODEL, value)?;
        Ok(Self {
            kind: f.literal("kind", TaskKind::from_text)?,
            sku: f.string("sku")?,
            quantity: f.int("quantity")?,
            unit_price_cents: f.int("unit_price_cents")?,
            expected_total_cents: f.int("expected_total_cents")?,
        })
    }
}

impl Record for QuoteTask {
    const MODEL: &'static str = "QuoteTask";

    fn to_value(&self) -> Value {
        object([
            ("kind", text(self.kind.as_str())),
            ("sku", text(&self.sku)),
            ("quantity", Value::Int(self.quantity.clone())),
            (
                "unit_price_cents",
                Value::Int(self.unit_price_cents.clone()),
            ),
            (
                "expected_total_cents",
                Value::Int(self.expected_total_cents.clone()),
            ),
        ])
    }

    fn any_values(&self) -> Vec<&Value> {
        Vec::new()
    }
}

/// `TestProfile`: roles, task, conditions and evaluator of a Track run.
#[derive(Debug, Clone, PartialEq)]
pub struct TestProfile {
    pub name: String,
    pub task: QuoteTask,
    pub roles: Map<String>,
    pub capabilities: Map<Vec<String>>,
    pub fault: Fault,
    pub lease_seconds: f64,
    pub evaluator: String,
    /// Defaults to empty.
    pub runtimes: Map<String>,
}

impl FromValue for TestProfile {
    fn from_value(value: &Value) -> Result<Self, Error> {
        let f = Fields::of(Self::MODEL, value)?;
        Ok(Self {
            name: f.string("name")?,
            task: f.record("task")?,
            roles: f.str_map("roles", false)?,
            capabilities: f.str_list_map("capabilities")?,
            fault: f.literal("fault", Fault::from_text)?,
            lease_seconds: f.float("lease_seconds")?,
            evaluator: f.string("evaluator")?,
            runtimes: f.str_map("runtimes", true)?,
        })
    }
}

impl Record for TestProfile {
    const MODEL: &'static str = "TestProfile";

    fn to_value(&self) -> Value {
        object([
            ("name", text(&self.name)),
            ("task", self.task.to_value()),
            ("roles", str_map(&self.roles)),
            ("capabilities", str_list_map(&self.capabilities)),
            ("fault", text(self.fault.as_str())),
            ("lease_seconds", Value::Float(self.lease_seconds)),
            ("evaluator", text(&self.evaluator)),
            ("runtimes", str_map(&self.runtimes)),
        ])
    }

    fn any_values(&self) -> Vec<&Value> {
        Vec::new()
    }
}
