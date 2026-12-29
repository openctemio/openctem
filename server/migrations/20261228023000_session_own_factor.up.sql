-- A session issued by an organization's identity provider can carry the proof of the
-- account's own second factor, given in place after the sign-in.
--
-- Live impact: two nullable columns without a default (no rewrite), a short exclusive
-- lock on sessions and user_mfa_challenges. The latter holds only minutes of sign-ins.
SET LOCAL lock_timeout = '2s';

ALTER TABLE sessions ADD COLUMN own_factor_at timestamptz;
COMMENT ON COLUMN sessions.own_factor_at IS
    'When the person proved the account''s own second factor for this single sign-on session. Not the provider''s proof (mfa_evidence).';

ALTER TABLE user_mfa_challenges ADD COLUMN session_id uuid;
COMMENT ON COLUMN user_mfa_challenges.session_id IS
    'The single sign-on session a verify_session challenge continues.';
-- lock-ok(constraint): the table keeps a few minutes of sign-ins and the new column is empty
ALTER TABLE user_mfa_challenges
    ADD CONSTRAINT fk_user_mfa_challenges_session FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE;
-- lock-ok(index): the table keeps a few minutes of sign-ins and no row has the new column yet
CREATE INDEX idx_user_mfa_challenges_session ON user_mfa_challenges (session_id) WHERE session_id IS NOT NULL;

ALTER TABLE user_mfa_challenges DROP CONSTRAINT user_mfa_challenges_purpose_check;
-- lock-ok(constraint): the table keeps a few minutes of sign-ins
ALTER TABLE user_mfa_challenges
    ADD CONSTRAINT user_mfa_challenges_purpose_check
    CHECK (purpose IN ('verify', 'enroll', 'verify_session') AND (purpose = 'verify_session') = (session_id IS NOT NULL));
