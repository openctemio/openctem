-- Unsent drafts and rejection reasons are lost; versions keep their chunks.
ALTER TABLE ai_knowledge_documents
    DROP COLUMN IF EXISTS authors,
    DROP COLUMN IF EXISTS approved_digest,
    DROP COLUMN IF EXISTS rejected_reason,
    DROP COLUMN IF EXISTS content;
DROP TABLE IF EXISTS ai_knowledge_drafts;
