-- Answers lose their class. After the next upgrade they count as restricted.
SET LOCAL lock_timeout = '2s';

ALTER TABLE ai_assistant_messages DROP COLUMN IF EXISTS data_class;
