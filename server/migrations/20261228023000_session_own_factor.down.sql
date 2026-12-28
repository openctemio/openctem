SET LOCAL lock_timeout = '2s';

-- lock-ok(dml): sign-in steps live five minutes, a handful of rows
DELETE FROM user_mfa_challenges WHERE purpose = 'verify_session';
ALTER TABLE user_mfa_challenges DROP CONSTRAINT user_mfa_challenges_purpose_check;
ALTER TABLE user_mfa_challenges
    ADD CONSTRAINT user_mfa_challenges_purpose_check
    CHECK (purpose::text = ANY (ARRAY['verify'::character varying, 'enroll'::character varying]::text[]));
ALTER TABLE user_mfa_challenges DROP COLUMN IF EXISTS session_id;
ALTER TABLE sessions DROP COLUMN IF EXISTS own_factor_at;
