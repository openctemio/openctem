-- What a question was about: the record or the filtered list that was open when
-- it was asked ("finding <id>", or the filter without any typed text), so a later
-- question in the same conversation is understood. '' = no page, and every
-- question asked before this column. A constant default does not rewrite the table.
ALTER TABLE ai_assistant_messages
    ADD COLUMN IF NOT EXISTS page text NOT NULL DEFAULT '';

COMMENT ON COLUMN ai_assistant_messages.page IS 'The record (type and id) or list filter a question was about; never a title or typed text. Empty: none.';
