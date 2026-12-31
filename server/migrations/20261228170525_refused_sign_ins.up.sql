-- Refused sign-ins of an address that has no password here, for the platform
-- console (docs/specs/refused-sign-ins-stay-visible.md).
--
-- One row per address, reason and UTC day. The address is only a keyed hash
-- (HMAC-SHA-256); there is no organization, account, network address or user
-- agent. Anybody on the internet can cause a row, so the writer allows a
-- fixed number of new rows a day; the row with reason not_kept and an empty
-- key counts the tries of that day that found no room. Rows are kept 30 days
-- (refused-sign-in-retention controller).
--
-- Live impact: a new, empty table.
CREATE TABLE refused_sign_ins (
    address_key bytea       NOT NULL,
    day         date        NOT NULL,
    reason      text        NOT NULL,
    tries       bigint      NOT NULL,
    first_at    timestamptz NOT NULL,
    last_at     timestamptz NOT NULL,
    CONSTRAINT pk_refused_sign_ins PRIMARY KEY (address_key, day, reason),
    CONSTRAINT chk_refused_sign_ins_key CHECK (octet_length(address_key) = CASE WHEN reason = 'not_kept' THEN 0 ELSE 32 END),
    CONSTRAINT chk_refused_sign_ins_reason CHECK (reason ~ '^[a-z_]{1,40}$'),
    CONSTRAINT chk_refused_sign_ins_tries CHECK (tries > 0)
);
-- For the room left today and the removal of old days.
CREATE INDEX idx_refused_sign_ins_day ON refused_sign_ins (day);
COMMENT ON TABLE refused_sign_ins IS
    'Refused sign-ins by keyed hash of the address, for platform administrators only. Belongs to no organization and is never shown to one.';
