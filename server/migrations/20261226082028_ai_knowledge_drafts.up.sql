-- Knowledge workspace (docs/specs/ai-knowledge-workspace.md).
--
--   ai_knowledge_drafts     the one draft of a knowledge file (lineage). Its text
--                           is encrypted with the installation key and has no
--                           chunks, so no search can reach it. The lineage has no
--                           foreign key: a new file is a draft before it has a
--                           version.
--   ai_knowledge_documents  content: the text as written (older versions have
--                           only their chunks); rejected_reason: why this version
--                           was refused; authors: everybody who wrote in it
--                           (empty: the creator alone); approved_digest: what
--                           exactly was approved.
--
-- Live impact: one new table, four columns without a rewrite (nullable, or a
-- constant default). No row is changed.

CREATE TABLE ai_knowledge_drafts (
    tenant_id   uuid         NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    lineage_id  uuid         NOT NULL,
    source_id   uuid         NOT NULL,
    title       varchar(200) NOT NULL,
    content_enc text         NOT NULL,
    bytes       integer      NOT NULL,
    revision    integer      NOT NULL DEFAULT 1,
    authors     uuid[]       NOT NULL,
    created_by  uuid         REFERENCES users(id) ON DELETE SET NULL,
    updated_by  uuid         REFERENCES users(id) ON DELETE SET NULL,
    created_at  timestamptz  NOT NULL DEFAULT now(),
    updated_at  timestamptz  NOT NULL DEFAULT now(),
    CONSTRAINT pk_ai_knowledge_drafts PRIMARY KEY (lineage_id),
    CONSTRAINT fk_ai_knowledge_drafts_source FOREIGN KEY (source_id, tenant_id)
        REFERENCES ai_knowledge_sources (id, tenant_id) ON DELETE CASCADE,
    CONSTRAINT chk_ai_knowledge_drafts_title CHECK (length(btrim(title)) BETWEEN 1 AND 200),
    CONSTRAINT chk_ai_knowledge_drafts_size CHECK (bytes BETWEEN 0 AND 262144 AND revision >= 1)
);
CREATE INDEX idx_ai_knowledge_drafts_source ON ai_knowledge_drafts (tenant_id, source_id);
CREATE INDEX idx_ai_knowledge_drafts_created_by ON ai_knowledge_drafts (created_by) WHERE created_by IS NOT NULL;
CREATE INDEX idx_ai_knowledge_drafts_updated_by ON ai_knowledge_drafts (updated_by) WHERE updated_by IS NOT NULL;
COMMENT ON TABLE ai_knowledge_drafts IS
    'Unsent text of a knowledge file, one per file. Never retrieved by an AI agent.';
COMMENT ON COLUMN ai_knowledge_drafts.content_enc IS
    'The text, encrypted with the installation key (rotated by cmd/rekey).';

CREATE POLICY ai_knowledge_drafts_tenant_isolation ON ai_knowledge_drafts
    USING (((tenant_id = (NULLIF(current_setting('app.current_tenant_id'::text, true), ''::text))::uuid)
        OR (current_setting('app.is_platform_admin'::text, true) = 'true'::text)));

ALTER TABLE ai_knowledge_documents
    ADD COLUMN content text,
    ADD COLUMN rejected_reason varchar(500),
    ADD COLUMN approved_digest varchar(80),
    ADD COLUMN authors uuid[] NOT NULL DEFAULT '{}';
COMMENT ON COLUMN ai_knowledge_documents.content IS
    'The text as written. NULL on versions stored before it was kept: rebuilt from the chunks.';
COMMENT ON COLUMN ai_knowledge_documents.approved_digest IS
    'SHA-256 over folder, name, text and chunks as they were approved. Retrieval serves nothing else. NULL on versions approved before it was recorded.';
COMMENT ON COLUMN ai_knowledge_documents.authors IS
    'Everybody who wrote in this version or moved it, for the second-person rule. Empty: created_by alone.';
