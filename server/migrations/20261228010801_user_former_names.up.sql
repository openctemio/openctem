-- The name a person had before a rename, so that the history shows who did something
-- under the name of that time (docs/specs/via-person-and-names.md).
--
-- A trigger fills the table on a rename and empties it in the statement that erases the
-- account, so no caller can forget it. Renames made before this file were not recorded
-- and are not guessed. The table belongs to no organization, like users.
--
-- Live impact: a new table; the trigger needs a short lock on users that lets reads
-- through, and the limit keeps a wait for it short.
SET LOCAL lock_timeout = '2s';

CREATE TABLE user_former_names (
    user_id     uuid        NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    valid_until timestamptz NOT NULL,
    name        text        NOT NULL,
    CONSTRAINT pk_user_former_names PRIMARY KEY (user_id, valid_until),
    CONSTRAINT chk_user_former_names_name CHECK (name <> '')
);
COMMENT ON TABLE user_former_names IS
    'A name a person had until a rename. Personal data: written and removed only by the triggers on users, read only for a record the reader may open.';
COMMENT ON COLUMN user_former_names.valid_until IS
    'When the next name replaced this one.';

CREATE FUNCTION keep_former_user_name() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = public, pg_temp
    AS $$
BEGIN
    IF NEW.erased_at IS NOT NULL THEN
        DELETE FROM user_former_names WHERE user_id = NEW.id;
    ELSIF COALESCE(OLD.name, '') <> '' THEN
        -- Two renames in one transaction: nobody saw the name between them.
        INSERT INTO user_former_names (user_id, valid_until, name)
        VALUES (NEW.id, now(), OLD.name)
        ON CONFLICT (user_id, valid_until) DO NOTHING;
    END IF;
    RETURN NULL;
END;
$$;
CREATE TRIGGER trigger_keep_former_user_name
    AFTER UPDATE OF name, erased_at ON users
    FOR EACH ROW
    WHEN (OLD.name IS DISTINCT FROM NEW.name OR OLD.erased_at IS DISTINCT FROM NEW.erased_at)
    EXECUTE FUNCTION keep_former_user_name();
