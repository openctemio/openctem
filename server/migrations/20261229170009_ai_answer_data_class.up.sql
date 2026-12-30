-- The most sensitive class of data an answer of the assistant could be written from
-- (docs/architecture/ai-assistant.md). A conversation goes back to the AI model with
-- the next question only as far as the class in force then allows. NULL: a question,
-- or an answer from before this column, which counts as restricted.
--
-- Live impact: a nullable column without a default changes the catalog only; the
-- check is not run over existing rows, which are all NULL.
SET LOCAL lock_timeout = '2s';

ALTER TABLE ai_assistant_messages ADD COLUMN data_class text;
ALTER TABLE ai_assistant_messages
    ADD CONSTRAINT chk_ai_assistant_messages_data_class
    CHECK (data_class IN ('public', 'internal', 'restricted')) NOT VALID;

COMMENT ON COLUMN ai_assistant_messages.data_class IS
    'The most sensitive class of data the answer could be written from (public, internal, restricted). NULL: a question, or an answer from before this was kept, which counts as restricted.';
