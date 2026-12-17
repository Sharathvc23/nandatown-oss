# Bounded native delegation

This optional feature lets a registered native agent propose a signed child
reservation task. The proposal creates an inactive child policy in the existing
ACT owner journal. A separate owner activation, verified provider fence, current
native participation and the child's holder proof are required before a send.
One native MCP dispatcher still owns the effect. No agent runtime is started.

## Trust and formats

The operator enrolls an Ed25519 holder public key for a native owned agent. Native
gateway/state bearer tokens do not enroll keys. Changing a key, its lease or its
revocation state increments the pin revision; old children do not inherit it.
The receipt signer remains the configured server signer, separately from holders.

New native domains are `nanda.agent-delegation/1`, `nanda.request-proof/1` and
`nanda.delegation-receipt/1`. Signatures cover the domain, a zero byte and RFC8785
JSON. Keys are lowercase hex; signatures use canonical unpadded base64url. Native
UUIDs and semantics are explicit. Original `towns.*` signatures, renderer JWTs
and native run/session proofs are separate contracts and are never relabelled.

A parent signature binds owner/tenant, parent policy revision/epoch, both holder
key revisions, child policy/job/agent, verified flow, resource/action scope,
exact single-unit reservation request, lifetime, recovery generation and nonce.
The server assigns the child operation UUIDv8 from the domain-separated SHA256
of those terms. Activation prepares that exact operation; another owner-prepared
operation still cannot change the signed task or exceed its single-use budget.
Nested delegation retains the original concrete reservation task.

Depth is at most five, lifetime at most one hour and resources at most 32.
Owner settings can tighten them. Every ancestor, holder and policy lease bounds
the child. The owner journal holds at most 64 holder pins/proposals and 4,096
consumed proof JTIs; exhaustion refuses rather than pruning replay records.
The delegation extension is bounded to 2 MiB within the owner journal limit.

## Native APIs

All paths below are prefixed `/api/nanda`. Owner APIs require native user auth
and the current encrypted owner revision for writes:

- `GET /delegation`, `GET /delegation/{child_policy_id}`: owner history.
- `POST /delegation/holder`, `/delegation/limits`: pins and tighter bounds.
- `POST /delegation/propose`: signed inactive proposal.
- `POST /delegation/activate`, `/delegation/withdraw`: explicit owner decisions.
- `GET /broker/candidates/{parent_policy_id}`: advisory registered candidates.

Native agent-state credentials access only `POST /agent-broker/propose`,
`GET /agent-broker/candidates/{parent_policy_id}` and
`GET /agent-broker/proposal/{child_policy_id}`. Native identity is authenticated
by the private state bridge; proposals must name that caller as parent. Responses
are scoped to that parent/child and expose no complete owner journal. State
credentials cannot activate proposals or enroll holder keys. Candidate selection
is advisory, not a grant. No general contract-net bidding is implemented.

Proposal installation, nonce recording and inactive child policy share one
owner-row transaction. A failed write rolls them all back; retrying the same
signed nonce/digest recovers the proposal. Withdrawal is monotonic. Provider
activation uses ACT's existing verified fence API, then owner activation makes
the proposal usable. A process restart does not create new authority.

## Effect admission and replay

Use the native bearer endpoint `POST /api/mcp` with `nanda-holder-proof` containing
`base64url(JCS(proof)).signature`. `RequestProof` in the crate is the wire schema.
It binds `htm=POST`, `htu=/api/mcp`, SHA256 of RFC8785 of the **full JSON RPC body**,
SHA256 of the actual bearer, owner/tenant/agent/policy/flow, key revision, epoch,
recovery generation, a timestamp within 60 seconds, and a bounded JTI. This
native body binding is canonical JSON, unlike the original Town raw-wire proof.
The server builds the context from authenticated HTTP input, never RPC fields.
URL credentials and unbound gateway callers cannot admit delegated effects.

At claim, current lineage, signatures, exact task, scope, expiry, epoch,
revocation and all key versions are rechecked. SQL locks also require every
lineage agent to remain owned, non-deleted and participating in the current live
flow. Existing native connector permission/HITL and any inherited LOCP guard
remain required. Pin/config/lineage changes are serialized by the same owner row.

The child, each ancestor and the owner share action-count limits. Concurrent
siblings cannot reset the parent's allowance. Proof JTI consumption, ancestor
charges, operation claim and signed AAE evidence commit atomically. Store/signing
failure authorizes no send. AAE parameters bind delegation and holder proof
digests, not the raw bearer or proof. Historical signed receipts explicitly state
`execution_authorized=false`; they are not reusable execution permits.

A committed operation can be read back with a current valid proof and lineage,
returning `may_send=false` without writing or charging again. A consumed JTI is
accepted only for the identical operation/proof digest. Fresh JTI replay proofs
are checked but not consumed because they cannot send. Expired/withdrawn lineage
blocks even readback through this effect path; owner history remains available.

## Verification and limits

Rust tests cover native framing against the original Python canonicalizer and
signer, unchanged original proof data, exact task binding, signature/encoding,
scope/nonce/depth/lifetime, key revision, revocation, shared ancestor budgets,
proof substitution and read-only replay. Native HTTP tests include state-auth
brokering, failed proposal persistence/retry, owner activation separation,
method/path/body/bearer substitution, failed claim rollback, sibling races and
removal of ancestor flow participation. Provider calls and effects are counted
independently. Reference provenance and original MIT notices are committed.

This adds bounded same-owner tasks for the existing participating reservation
provider. It does not add monetary allocation, external endpoint authority,
cross-owner transfer, automatic spawning, AgentFork, native key-store completion
or arbitrary-provider recovery. See [ACT](NANDA_ACTION_GATE.md) and
[LOCP](NANDA_LOCP.md) for their remaining boundaries.
