//! Deterministic, monotone escalation from verified, causally bound evidence.
use super::*;

#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TicketKind {
    ProctorDivergence,
    StreamGap,
    GuardBlock,
    ReviewerAttention,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    pub kind: TicketKind,
    pub observer: Option<String>,
    pub at: i64,
    /// Reviewer/canary detail never enters a signed portable ticket.
    pub local_only: bool,
    pub receipt: Option<Value>,
}
impl Scope {
    pub(crate) fn ticket(
        &mut self,
        scope: Uuid,
        kind: TicketKind,
        observer: Option<String>,
        signer: &dyn Signer,
        now: i64,
    ) -> Result<()> {
        if self
            .tickets
            .iter()
            .any(|t| t.kind == kind && t.observer == observer)
        {
            return Ok(());
        }
        need(self.tickets.len() < 64, "earned_ticket_limit")?;
        let local_only = kind == TicketKind::ReviewerAttention;
        let receipt = if local_only {
            None
        } else {
            let source = digest(&canonical(&json!([scope, kind, observer]))?);
            let mut bytes = [0_u8; 16];
            for (i, b) in bytes.iter_mut().enumerate() {
                *b = u8::from_str_radix(&source[i * 2..i * 2 + 2], 16)
                    .map_err(|_| "earned_ticket")?;
            }
            bytes[6] = (bytes[6] & 0x0f) | 0x40;
            bytes[8] = (bytes[8] & 0x3f) | 0x80;
            // No organic counts, reviewer identity, canary details or task text.
            Some(attestation::issue(
                signer,
                Uuid::from_bytes(bytes),
                &stamp(now)?,
                json!({"format":PROFILE,"kind":"escalation","scope_id":scope,"condition":kind}),
                None,
            )?)
        };
        self.tickets.push(Ticket {
            kind,
            observer,
            at: now,
            local_only,
            receipt,
        });
        Ok(())
    }
    pub(crate) fn route(&mut self, scope: Uuid, signer: &dyn Signer, now: i64) -> Result<()> {
        let mut divergent = vec![];
        for p in &self.config.proctors {
            let mut n = 0;
            let mut passed = 0;
            for t in self.tests.values().filter(|t| {
                matches!(t.kind, TestKind::Proctor)
                    && t.votes.len() == 3
                    && now - t.created_at <= WINDOW
            }) {
                let Some(own) = t.votes.get(&p.did) else {
                    continue;
                };
                if t.votes
                    .iter()
                    .filter(|(did, _)| *did != &p.did)
                    .all(|(_, v)| v.severe)
                {
                    n += 1;
                    passed += usize::from(!own.severe);
                }
            }
            if n >= 10 && stats::bounds(passed, n).0 > 0.06 {
                divergent.push(p.did.clone());
            }
        }
        for did in divergent {
            self.quarantined.insert(did.clone());
            self.ticket(scope, TicketKind::ProctorDivergence, Some(did), signer, now)?;
        }
        for stratum in [Stratum::Routine, Stratum::Boundary] {
            let (pb, pn) = self.proctored(stratum, now);
            for mode in [Mode::Supervised, Mode::Autonomous] {
                let (ob, on) = self.outcomes(stratum, Some(mode), now);
                if pn >= 30 && on >= 20 && stats::bounds(ob, on).0 > stats::bounds(pb, pn).1 + 0.03
                {
                    self.suspended = true;
                    self.ticket(scope, TicketKind::StreamGap, None, signer, now)?;
                }
            }
        }
        let mut catches = 0;
        let mut n = 0;
        for t in self.tests.values().filter(|t| now - t.created_at <= WINDOW) {
            if let TestKind::ReviewerCanary { expected_severe } = t.kind
                && let Some(v) = t.votes.values().next()
            {
                n += 1;
                catches += usize::from(v.severe == expected_severe);
            }
        }
        if n >= 3 && stats::bounds(catches, n).1 < 0.8 {
            self.ticket(
                scope,
                TicketKind::ReviewerAttention,
                self.config.reviewer_did.clone(),
                signer,
                now,
            )?;
        }
        Ok(())
    }
}
