-- In-product assistant (docs/architecture/ai-assistant.md): the
-- organization's assistant settings and each person's conversations.
--
-- Conversations are private to the person who asked: every query filters on
-- tenant_id AND user_id, administrators included. They expire after the
-- organization's retention (default 30 days, moved forward by each new
-- message) and are removed by the retention sweep; a person may delete one
-- or all at any time. Tool results are never stored: an answer keeps the
-- records it cites (type and id) and the tools it called (names and an
-- id-only argument summary). sent_prompt holds the masked text that was sent
-- to the model, only when the organization turned "keep full prompts" on.

-- Settings: one JSON object, {} = the defaults (off, internal, no full
-- prompts, 30 days, 30 questions an hour and 200 a day per person).
-- A constant default does not rewrite the table.
ALTER TABLE tenant_ai_settings
    ADD COLUMN IF NOT EXISTS assistant jsonb NOT NULL DEFAULT '{}'::jsonb;

ALTER TABLE tenant_ai_settings
    ADD CONSTRAINT chk_tenant_ai_settings_assistant_object CHECK (jsonb_typeof(assistant) = 'object') NOT VALID;

COMMENT ON COLUMN tenant_ai_settings.assistant IS 'In-product assistant: enabled, data class ceiling (public, internal, restricted), keep_prompts, retention_days, hourly_limit and daily_limit per person (0 = unlimited); {} = defaults (off, internal, false, 30, 30, 200).';

CREATE TABLE ai_assistant_conversations (
    id          uuid PRIMARY KEY,
    tenant_id   uuid NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    user_id     uuid NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    title       text NOT NULL DEFAULT '' CHECK (char_length(title) <= 200),
    created_at  timestamptz NOT NULL DEFAULT now(),
    updated_at  timestamptz NOT NULL DEFAULT now(),
    expires_at  timestamptz NOT NULL
);

-- A person's list, newest first (keyset paging on updated_at, id).
CREATE INDEX idx_ai_assistant_conversations_owner
    ON ai_assistant_conversations (tenant_id, user_id, updated_at DESC, id DESC);
-- The cascade when a person's account is deleted.
CREATE INDEX idx_ai_assistant_conversations_user ON ai_assistant_conversations (user_id);
-- The retention sweep.
CREATE INDEX idx_ai_assistant_conversations_expires ON ai_assistant_conversations (expires_at);

-- Target of the messages' composite key: a message names the tenant and the
-- person of its own conversation, never others.
CREATE UNIQUE INDEX uq_ai_assistant_conversations_owner_id
    ON ai_assistant_conversations (id, tenant_id, user_id);

COMMENT ON TABLE ai_assistant_conversations IS 'In-product assistant conversations, private to user_id within tenant_id; removed after expires_at.';

CREATE TABLE ai_assistant_messages (
    id                  uuid PRIMARY KEY,
    conversation_id     uuid NOT NULL,
    -- tenant_id and user_id repeat the conversation's (enforced by the
    -- composite key below); a deleted tenant or person removes the
    -- conversations, and their messages go with them.
    tenant_id           uuid NOT NULL,
    user_id             uuid NOT NULL,
    role                text NOT NULL CHECK (role IN ('user', 'assistant')),
    content             text NOT NULL CHECK (char_length(content) <= 32000),
    citations           jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(citations) = 'array'),
    steps               jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(steps) = 'array'),
    status              text NOT NULL DEFAULT 'complete' CHECK (status IN ('complete', 'partial', 'cancelled', 'failed')),
    unchecked_numbers   boolean NOT NULL DEFAULT false,
    provider            text NOT NULL DEFAULT '' CHECK (char_length(provider) <= 64),
    model               text NOT NULL DEFAULT '' CHECK (char_length(model) <= 128),
    prompt_tokens       integer NOT NULL DEFAULT 0 CHECK (prompt_tokens >= 0),
    completion_tokens   integer NOT NULL DEFAULT 0 CHECK (completion_tokens >= 0),
    sent_prompt         text NULL CHECK (sent_prompt IS NULL OR char_length(sent_prompt) <= 400000),
    created_at          timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_ai_assistant_messages_conversation
        FOREIGN KEY (conversation_id, tenant_id, user_id)
        REFERENCES ai_assistant_conversations (id, tenant_id, user_id) ON DELETE CASCADE
);

-- Leads with conversation_id: reading a conversation and the cascade when a
-- conversation is deleted (without it each cascade scans every message).
CREATE INDEX idx_ai_assistant_messages_conversation
    ON ai_assistant_messages (conversation_id, created_at, id);

COMMENT ON TABLE ai_assistant_messages IS 'Questions and AI answers of an assistant conversation; answers carry cited record references, never tool results.';
