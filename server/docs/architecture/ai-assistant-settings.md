# In-product assistant: settings and conversations

Status: shipped. The permission rule and the tools the assistant reads with
are described in `ai-assistant.md`.

## Organization settings

`GET`/`PUT /api/v1/organization/settings/ai/assistant`, stored in
`tenant_ai_settings.assistant` (jsonb; `{}` or a missing field reads as the
default).

| Setting | Default | Bounds |
| --- | --- | --- |
| `enabled` | off | members can ask the assistant only when it is on and the organization's AI is on |
| `ceiling` | `internal` | `public`, `internal`, `restricted`; `restricted` only for the organization's own AI provider or a platform model marked as internal (400 `AI_RESTRICTED_NEEDS_OWN_PROVIDER`), and only until that connection changes ([rule](ai-use-cases.md#where-restricted-may-go)) |
| `keep_prompts` | off | keeps the masked text sent to the AI provider with each answer |
| `retention_days` | 30 | 1 to 365, counted from a conversation's last message |
| `hourly_limit`, `daily_limit` | 30, 200 | questions one person may ask; 0 = unlimited, at most 100000 |

Reading needs `settings:read`, `ai_settings:read` or `ai_settings:limit`; a change needs
`ai_settings:limit`, and whoever is no owner or administrator only tightens (403
`AI_LOOSENING_ADMIN`). A setting changed since it was read is 409. A change that sends more, keeps more or allows more (turning
it on, a higher ceiling, keeping prompts, a longer retention, a higher or
unlimited limit) needs a recent second factor (403 `STEP_UP_REQUIRED`), is
audited `assistant.settings_updated` at critical severity, and every owner and
administrator is told. The opposite changes apply at once. A shorter retention
also applies to the conversations kept already, in the same transaction.

A stored value that cannot be read falls back to the safe default (off,
`internal`, nothing kept).

## Conversations

Tables `ai_assistant_conversations` and `ai_assistant_messages`. A
conversation belongs to one person in one organization:

- The tenant and the person come from the signed-in session, never from the
  request. Every statement, reads, writes and deletes alike, filters on both
  `tenant_id` and `user_id`, so an administrator cannot read or delete another
  person's conversations either; another person's id answers 404.
- API keys and MCP connections are refused (403): the conversations are the
  person's own record of what they asked.
- Messages store the text, the references the answer used (record type and id,
  or a tool and its filter; never record content), the tool calls made (name
  and an id-only argument summary), token counts and, only with
  `keep_prompts`, the masked text sent.

| Route | What it does |
| --- | --- |
| `GET /api/v1/assistant/conversations?cursor=&limit=` | the person's conversations, newest first, keyset paged (limit default 20, at most 100) |
| `DELETE /api/v1/assistant/conversations/{id}` | deletes one, with its messages |
| `DELETE /api/v1/assistant/conversations` | deletes all of the person's conversations in this organization |

Deleting is audited `assistant.conversations_deleted` (low, count only, no
content).

`GET /api/v1/assistant/status`, `POST /conversations`, `GET /conversations/{id}`,
`POST /conversations/{id}/messages` and `POST /conversations/{id}/cancel` are
described in `ai-assistant.md`.

## Retention

The `assistant-retention` controller runs hourly on one replica and deletes
expired conversations (messages cascade) in batches of 1,000, at most 20
batches a run. Offboarding a member deletes their conversations at once.

## Indexes

- `(tenant_id, user_id, updated_at DESC, id DESC)` on conversations: the list
  and its keyset cursor.
- `(expires_at)` on conversations: the sweep.
- `(user_id)` on conversations: the cascade when an account is deleted.
- Messages carry one composite key `(conversation_id, tenant_id, user_id)` to
  their conversation: a message cannot name another tenant or person, and a
  deleted tenant or account removes messages through their conversations.
- `(conversation_id, created_at, id)` on messages: reading a conversation
  and the cascade when a conversation is deleted.
