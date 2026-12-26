# Choosing the model from the list of the provider

- Status: Building
- Design: [ai-triage.md](../architecture/ai-triage.md)
- Builds on: [ai-model-list-and-window.md](ai-model-list-and-window.md)

## Problem

A person who connects an AI provider gives its address and key and then has to know the exact name of a model. The names
arrive only as a by-product of "Test connection", and nothing on the form says so. A form nobody has touched is red.

Solved when "Model", the field after the address and the key, offers the names the provider has, any name can still be
typed, and nothing is red before the person made a mistake.

## Requirements

- **R1.** The order of the form is provider, address, key, model, the same for an organization and for the platform.
- **R2.** "Model" takes typing and offers a list. Opening the list reads the names once for a connection; a button beside
  the field reads them again. Nothing is read while the page opens, while an address or a key is typed, or before
  what the connection needs is there.
- **R3.** The field says in words: loading, the only model (filled in when the field is empty), no list on this server, a
  key that may not list the models, or why the list could not be read. In every state a name can be typed. What was typed is never replaced, by a list or by
  a test that ends later.
- **R4.** A name that is not in the list can be saved. A quiet note says that it is not there.
- **R5.** Reading the names is the connection test with `models_only`. No question is sent to a model, so it costs nothing;
  the format is not searched and the window not checked. A server without a list is an answer without names, not an error; a
  refused list (403) is one too, marked `list_denied`.
- **R6.** It is a test in every other way: same permission and confirmation, address rules, limit of tries and audit event.
  The audit row says `models_only`. The model on the form plays no part.
- **R7.** A stored key or extra header goes only to the destination it was entered for. The key is in no answer, log or
  error, redirects are not followed, and only names that could be saved are returned, at most 500.
- **R8.** Names belong to the connection they were read with. With another provider, address, key or sign-in they are gone,
  also when their answer comes later.
- **R9.** A missing value is red only after the person left its field empty or pressed Save. Save with something missing
  saves nothing, shows what is missing and goes to the first such field.
  A press that takes the person out of the field counts for what was pressed: the red line, which moves what is below
  it, waits until the pointer is released.
- **R10.** The field works with the keyboard alone (arrows, Enter, Escape) and names its state to a screen reader. Enter
  never picks a name that was not chosen with the arrows.

## Acceptance scenarios

1. **Only the names** (R5). Any provider, several names or one: one GET, no question, the names sorted.
2. **No list** (R5). 404, 403, a page, a redirect, or Azure: no names and no error. After a 403 the field says that the key may not
   list the models.
3. **Refused** (R3, R5). 401: `auth_failed`, one request.
4. **Stored key, another address** (R7). Nothing is sent, the key is asked for again.
5. **Private address** (R6, R7). An organization reads `blocked_address`, nothing is sent.
6. **Fourth try** (R6). Reading and testing share the limit: the fourth in a burst is refused.
7. **Audit** (R6, R7). One row of the test with `models_only`, without the key.
8. **Platform, provider by name** (R5, R6). A key and no model, or a model that is not allowed: the names are read. Without a
   key nothing is sent.
9. **Open twice** (R2). One request. The button makes a second one.
10. **Typing the address** (R2). No request, however long it takes.
11. **One name** (R3). Empty field: filled in, and said. Something typed before the answer: kept.
12. **Not in the list** (R4). The note shows, Save works.
13. **Key refused, address not reached, address refused, no list** (R3). The reason in words, typing works.
14. **Another address while loading** (R8). The late names are not offered.
15. **Fresh form** (R9). Nothing is red. Leaving the address empty: only the address is. Save: everything missing is, and
    nothing is sent.
16. **Press from an empty field** (R9). Pressing a button below it, with a mouse or a finger: the button is pressed, then
    the field is red.
17. **Keyboard** (R10). Arrow down opens, arrows move, Enter picks, Escape closes and keeps the text.

## Permissions and isolation

- Who may do it: who may test the connection. The routes and their gates do not change.
- Another organization: the organization comes from the sign-in, never from the request; there is no object to ask for.
- What could be abused: reading a key by pointing the form at another server (R7), looking around the platform's network
  (R6, the same answer for each address nobody can use), and many requests (R6, the shared limit).
- Audit: `ai_settings.tested` for an organization, the platform's AI test event for the console.

## Data

- Migration: none. Nothing is stored; the names stay in the open page.

## Interface

- `models_only` (boolean, default false) in the body of `POST /api/v1/organization/settings/ai/test` and
  `POST /api/v1/admin/settings/ai/test`. The answer is that of a test without a model: `choose_model` and `models`,
  and `list_denied` (boolean) when the server refused to list them.
- An older server does not know `models_only`; web and server ship together.

## Out of scope

- Prices, sizes or abilities of the models. Suggestions for "Allowed models".

## Tests

| Requirement | Test |
|---|---|
| R5, R7 | `internal/infra/llm` `TestCheck_ModelsOnly*` |
| R6, R7 | `internal/app/tenantai` `TestModelsOnly*`, `internal/app/platformai` `TestTest_ModelsOnly*` |
| R5, R6 | `internal/infra/http/handler` `TestAISettingsHandler_ModelsOnly`, `TestPlatformAITest_ModelsOnly` |
| R1 to R4, R8, R9 | `ai-source-card.test.tsx`, `console-moved-settings.test.tsx`, `ai-model-field.test.tsx` |
| R9 | `use-shown-errors.test.tsx`, `web/e2e/specs/76-ai-own-provider.spec.ts` |
| R10 | `suggest-input.test.tsx` |
