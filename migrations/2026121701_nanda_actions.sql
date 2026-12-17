-- NANDA-owned action admission, not an execution worker or a second auth store.
-- The encrypted owner document contains policies, claims, exposure and signed
-- decisions, committed under one row lock. Never initialize it from a tool call.
CREATE TABLE nanda_action_owners (
    owner_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE RESTRICT,
    revision BIGINT NOT NULL CHECK (revision > 0),
    sealed_state TEXT NOT NULL CHECK (octet_length(sealed_state) <= 8388608)
);
