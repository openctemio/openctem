-- Counts of failed sign-in tries, one row per account and place (a browser, a
-- network, the code step from unknown places, or the person's own signed-in
-- checks). users.failed_login_attempts and locked_until stay: they are the
-- count password tries from all unknown places share.
CREATE TABLE sign_in_doors (
    user_id        uuid        NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind           text        NOT NULL CHECK (kind IN ('browser', 'network', 'second_step', 'signed_in')),
    door_key       bytea       NOT NULL, -- keyed hash, never the address
    failures       integer     NOT NULL DEFAULT 0,
    locked_until   timestamptz,
    last_failed_at timestamptz,
    last_failed_reason text,
    signed_in_at   timestamptz,
    updated_at     timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, kind, door_key)
);

CREATE INDEX idx_sign_in_doors_updated_at ON sign_in_doors (updated_at);
