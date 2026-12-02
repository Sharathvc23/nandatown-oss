//! A run and what happened in it: the attempt, its intents, its events and its messages.

use super::{
    Fields, FromValue, Map, Record, any_map, object, optional_float, optional_text, str_map, text,
};
use crate::Error;
use crate::pyjson::{Object, Value};

/// `RunRecord`: the attempt — participants, versions and configuration.
#[derive(Debug, Clone, PartialEq)]
pub struct RunRecord {
    pub run_id: String,
    pub profile_name: String,
    pub profile_fingerprint: String,
    pub created_at: f64,
    pub participants: Vec<Object>,
    pub releases: Map<String>,
    /// Defaults to empty.
    pub config: Object,
}

impl FromValue for RunRecord {
    fn from_value(value: &Value) -> Result<Self, Error> {
        let f = Fields::of(Self::MODEL, value)?;
        Ok(Self {
            run_id: f.string("run_id")?,
            profile_name: f.string("profile_name")?,
            profile_fingerprint: f.string("profile_fingerprint")?,
            created_at: f.float("created_at")?,
            participants: f.any_map_list("participants")?,
            releases: f.str_map("releases", false)?,
            config: f.any_map("config", true)?,
        })
    }
}

impl Record for RunRecord {
    const MODEL: &'static str = "RunRecord";

    fn to_value(&self) -> Value {
        let participants = self.participants.iter().map(any_map).collect();
        object([
            ("run_id", text(&self.run_id)),
            ("profile_name", text(&self.profile_name)),
            ("profile_fingerprint", text(&self.profile_fingerprint)),
            ("created_at", Value::Float(self.created_at)),
            ("participants", Value::Array(participants)),
            ("releases", str_map(&self.releases)),
            ("config", any_map(&self.config)),
        ])
    }

    fn any_values(&self) -> Vec<&Value> {
        let participants = self.participants.iter().flat_map(|p| p.values());
        participants.chain(self.config.values()).collect()
    }
}

/// `Intent`: one requested action — send, claim or acknowledge.
#[derive(Debug, Clone, PartialEq)]
pub struct Intent {
    pub intent_id: String,
    pub run_id: String,
    pub at: f64,
    pub actor: String,
    pub action: String,
    pub payload: Object,
}

impl FromValue for Intent {
    fn from_value(value: &Value) -> Result<Self, Error> {
        let f = Fields::of(Self::MODEL, value)?;
        Ok(Self {
            intent_id: f.string("intent_id")?,
            run_id: f.string("run_id")?,
            at: f.float("at")?,
            actor: f.string("actor")?,
            action: f.string("action")?,
            payload: f.any_map("payload", false)?,
        })
    }
}

impl Record for Intent {
    const MODEL: &'static str = "Intent";

    fn to_value(&self) -> Value {
        object([
            ("intent_id", text(&self.intent_id)),
            ("run_id", text(&self.run_id)),
            ("at", Value::Float(self.at)),
            ("actor", text(&self.actor)),
            ("action", text(&self.action)),
            ("payload", any_map(&self.payload)),
        ])
    }

    fn any_values(&self) -> Vec<&Value> {
        self.payload.values().collect()
    }
}

/// `TownEvent`: one time-stamped fact, attributed to the observer that saw it.
#[derive(Debug, Clone, PartialEq)]
pub struct TownEvent {
    pub event_id: String,
    pub run_id: String,
    pub at: f64,
    pub observer: String,
    pub kind: String,
    pub subject: String,
    /// Defaults to empty.
    pub detail: Object,
}

impl FromValue for TownEvent {
    fn from_value(value: &Value) -> Result<Self, Error> {
        let f = Fields::of(Self::MODEL, value)?;
        Ok(Self {
            event_id: f.string("event_id")?,
            run_id: f.string("run_id")?,
            at: f.float("at")?,
            observer: f.string("observer")?,
            kind: f.string("kind")?,
            subject: f.string("subject")?,
            detail: f.any_map("detail", true)?,
        })
    }
}

impl Record for TownEvent {
    const MODEL: &'static str = "TownEvent";

    fn to_value(&self) -> Value {
        object([
            ("event_id", text(&self.event_id)),
            ("run_id", text(&self.run_id)),
            ("at", Value::Float(self.at)),
            ("observer", text(&self.observer)),
            ("kind", text(&self.kind)),
            ("subject", text(&self.subject)),
            ("detail", any_map(&self.detail)),
        ])
    }

    fn any_values(&self) -> Vec<&Value> {
        self.detail.values().collect()
    }
}

/// `AgentMessage`: one point-to-point work request or response between agents.
#[derive(Debug, Clone, PartialEq)]
pub struct AgentMessage {
    pub message_id: String,
    /// Defaults to `None`.
    pub conversation: Option<String>,
    pub sender: String,
    pub to: String,
    pub kind: String,
    pub body: Object,
    pub content_fingerprint: String,
    /// Defaults to `None`.
    pub expires_at: Option<f64>,
}

impl FromValue for AgentMessage {
    fn from_value(value: &Value) -> Result<Self, Error> {
        let f = Fields::of(Self::MODEL, value)?;
        Ok(Self {
            message_id: f.string("message_id")?,
            conversation: f.optional_string("conversation")?,
            sender: f.string("sender")?,
            to: f.string("to")?,
            kind: f.string("kind")?,
            body: f.any_map("body", false)?,
            content_fingerprint: f.string("content_fingerprint")?,
            expires_at: f.optional_float("expires_at")?,
        })
    }
}

impl Record for AgentMessage {
    const MODEL: &'static str = "AgentMessage";

    fn to_value(&self) -> Value {
        object([
            ("message_id", text(&self.message_id)),
            ("conversation", optional_text(self.conversation.as_ref())),
            ("sender", text(&self.sender)),
            ("to", text(&self.to)),
            ("kind", text(&self.kind)),
            ("body", any_map(&self.body)),
            ("content_fingerprint", text(&self.content_fingerprint)),
            ("expires_at", optional_float(self.expires_at)),
        ])
    }

    fn any_values(&self) -> Vec<&Value> {
        self.body.values().collect()
    }
}
