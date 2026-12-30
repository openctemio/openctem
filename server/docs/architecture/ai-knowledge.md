# Knowledge for AI agents

Design: [RFC-139](../rfcs/RFC-139-ai-knowledge-and-skills.md). AI agent principal: RFC-132. Bundle, masking and
contract: [ai-context-masking.md](ai-context-masking.md), [ai-analyze-contract.md](ai-analyze-contract.md).

An organization gives its AI agents prose that exists nowhere else in the platform: runbooks, conventions,
architecture notes. Facts the platform already models (assets, owners, criticality, SLAs, vulnerability intel) are
not knowledge; they reach the model through the bundle.

## Shipped vs planned

| Part | State |
|---|---|
| Sources, document versions, chunks; upload of text or Markdown | shipped |
| Credential refusal, prompt-injection quarantine, second-person approval, pending edits | shipped |
| Team visibility and data class, lexical retrieval as the AI agent | shipped |
| Retrieval in built-in single-shot runs, `kb:<n>` citations, retrieval record, `Sources:` line | shipped |
| Drafts, sending, approving, moving, renaming and restoring one file at a time (API) | shipped |
| Page for writing documents, Settings > AI > Knowledge ([spec](../specs/ai-knowledge-workspace.md)) | shipped |
| Find in a file, outline of headings, next file waiting for me | planned |
| Retrieval tools for AI workers, decision memory, skills, platform packs, URL and Git sources | planned |
| Vector retrieval | planned, only when measured |

## Console

`/settings/ai/knowledge` (`web/src/features/ai-knowledge`) needs `ai_knowledge:read`; every change needs
`ai_knowledge:manage`, checked by the server. The folder tree, the editor (CodeMirror, loaded only on this page), the
comparison and the saving of drafts are in `web/src/components/document-workspace` and know nothing about knowledge.
Text that could not be saved is kept in the browser per organization and person (`unsaved-copy.ts`).

## Data

```
ai_knowledge_sources        tenant, name, visibility (organization | teams), data_class (internal | restricted),
                            status (pending | approved | rejected | disabled), decided_by, self_approved
ai_knowledge_source_teams   the teams of a team source (trigger: same organization)
ai_knowledge_documents      one version per row: lineage_id, version, status (pending | approved | rejected |
                            superseded), quarantined + reason, content_sha256; one approved version per lineage;
                            content (exact text), authors, rejected_reason, approved_digest
ai_knowledge_drafts         at most one per lineage: folder, title, content_enc (encrypted), revision, authors
ai_knowledge_chunks         ordinal, title (heading path), body, search tsvector ('simple'), trigram on title
ai_run_knowledge            run, ordinal, chunk, document, source, version_digest, score, cited (no text)
ai_runs                     + retrieval_mode, retrieval_index
```

Migrations `20261031065120_ai_knowledge` and `20261226082028_ai_knowledge_drafts`. Every table carries `tenant_id` with a cascade and the tenant RLS policy;
children reference parents by `(id, tenant_id)`.

## Lifecycle

```mermaid
stateDiagram-v2
  [*] --> pending: create source
  pending --> approved: approve (the author records a self-approval; a second person when the organization asks for one, owner excepted)
  pending --> rejected: reject
  approved --> disabled: disable (at once)
  disabled --> approved: approve
```

A document version is added `pending`. Approving a source only lets AI agents read its approved texts; it approves no
text. Each version is approved on its own by the digest of what was read, which supersedes the version it replaces. A
quarantined version needs `acknowledge_quarantine`.

## Files and drafts

A file is a document with all its versions (its lineage). The rules are in the
[spec](../specs/ai-knowledge-workspace.md); what holds them:

- **A draft has no chunks**, so retrieval cannot find it. Its text is encrypted (`content_enc`, in the key rotation)
  and opened only for people who may read it: members of the folder's teams, its writers and the owner.
- **One writer at a time.** A save names the revision it read; another one answers `409 AI_KNOWLEDGE_DRAFT_CHANGED`
  with who saved and when.
- **Approval names one version**, checked with its authors under the folder's lock. Everybody who wrote in it, and
  whoever moved the file, is an author for the second-person rule.
- **Approval is for the exact text.** `approved_digest` covers folder, name, text and chunks (`knowledgeDigestSQL`). The
  approver sends the digest that came with the text they read; retrieval computes it again for the passages it chose
  and serves nothing else. It is a plain hash: it catches a changed row, not somebody who can write to the database and
  computes a matching one.
- **Approving a folder approves no text** (`POST .../sources/{id}/approve`): its waiting versions stay waiting. A folder
  that was off serves again what was approved before, still compared by digest.
- **Moving ends the approval.** The version in use waits again in the new folder. A new name is part of the text and
  is approved with it.
- A version from before the text was kept is rebuilt from its sections and says so.

## Retrieval

`aiknowledge.Service.Retrieve(tenant, agent, query, limit)`; the repository query:

- `tenant_id` of the run only;
- approved source and version;
- `data_class = 'internal'`, or restricted when the agent's ceiling is restricted; nothing under `public`;
- `visibility = 'organization'`, or the agent is an active member of an active team of the source;
- rank `ts_rank_cd(search, websearch_to_tsquery('simple', terms joined with or), 32) + 0.3 × word_similarity(query,
  title)`.

The built-in executor builds the query from the finding (title, CVE, CWE, tool, rule, asset name, type,
environment), retrieves five excerpts, and hands them to the bundle builder, which masks them with the run's key,
drops any that carries a credential, fences them and labels them `kb:<n>`. The run records what it saw before the
model call and the cited flags after.

## Rules in code

- `aianalysis.ReviewKnowledgeOnly`: a suggestion whose only resolved evidence is `kb:` refs never changes the
  finding; it becomes a comment.
- `kb:` refs resolve only to the ordinals the bundle sent (`aidom.CheckEvidence` with the bundle's refs).
- AI agents never hold `ai_knowledge:*` (`aianalysis.Denied`).

## API

| Route | Permission |
|---|---|
| `GET /api/v1/ai/knowledge/sources`, `GET .../sources/{id}` | `ai_knowledge:read` (without `manage`: only approved sources open to the caller, with the documents in use) |
| `POST .../sources`, `PATCH .../sources/{id}`, `POST .../sources/{id}/reject`, `.../disable`, `.../documents`, `DELETE .../documents/{id}`, `POST .../preview` | `ai_knowledge:manage` |
| `GET .../files`, `GET .../files/{id}`, `GET .../files/{id}/versions/{version_id}`, `GET .../sources/{id}/readers` | `ai_knowledge:read` (without `manage`: only text in use) |
| `POST .../files`, `PUT`, `DELETE .../files/{id}/draft`, `POST .../files/{id}/draft` (restore a version), `POST .../files/{id}/versions` (send), `POST .../files/{id}/reject`, `PATCH` (rename or move), `DELETE .../files/{id}` | `ai_knowledge:manage` |
| `POST .../files/{id}/approve` | `ai_knowledge:manage` + re-verification when the organization requires it |
| `DELETE .../sources/{id}`, `POST .../sources/{id}/approve` | `ai_knowledge:manage` + re-verification when the organization requires it |
| `GET /api/v1/ai/runs/{id}` | unchanged; adds `retrieval_mode` and `knowledge[]` |

All under the AI triage module gate. Audit actions `ai_knowledge.*`.

Members hold `ai_knowledge:read`. `aiknowledge.Source.ForMembers` decides with visibility what somebody without
`ai_knowledge:manage` reads: a restricted source only when it names a team they are in. The names of the excerpts an
analysis used follow the same rule. A person's own AI search reads no restricted source at all.

## Who approves

An author approving their own source or document versions is recorded as a
self-approval (`self_approved` on the audit entry). The organization's switch
`settings.security.high_risk_second_approver` (Settings > Approvals, "High-risk
automations and AI knowledge need a second person"; off by default, research
note 549 OD-7) makes a second person approve instead, the owner excepted. The
prompt-injection quarantine (an approver acknowledges quarantined versions)
and the refusal of secrets apply either way.
