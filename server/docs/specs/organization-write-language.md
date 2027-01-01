# The language an organization writes in

- Status: Building
- Design: none

## Problem

An organization that works in Vietnamese finds comments, reasons, notes and
drafts written by connected AI applications in English, because nothing tells
an application which language stored text is written in. Each person has to
repeat it in every conversation. It is solved when an organization says it once
and every connection is told.

Chat follows the person. Stored text follows the organization.

## Requirements

- **R1.** A language counts as chosen only when somebody set it. The stored
  default `en` of an organization that never set one is not a choice. A stored
  value other than `en` is.
- **R2.** The server marks the choice (`language_chosen`) when a request names
  `language`. No request can send the mark.
- **R3.** Every MCP tool answer, success or refusal, and `about_connection`
  carry `write_language` when the organization chose a language, outside
  `untrusted_data`. Without a choice the field is absent.
- **R4.** The connection instructions carry one sentence naming the language,
  only when chosen. The first 512 characters do not change, and the sentence
  ends before character 2048, where a client may cut.
- **R5.** It costs no extra query on a tool call and adds nothing to the list
  of tools.
- **R6.** General settings show a Language field beside Time zone: Not chosen,
  English, Tiếng Việt. Saving another setting does not send the language. A
  choice cannot be taken back to Not chosen. A stored language outside the
  offered ones is shown by name and can be saved.
- **R7.** Mail about one organization is in the language the recipient chose;
  a recipient who chose none gets that organization's language, also when they
  belong to several. Account mail that is about no organization is unchanged.

## Acceptance scenarios

1. **Default is silent** (R1, R3, R4)
   - Given an organization whose stored language is the default `en`
   - When an application connects and calls a tool
   - Then neither the instructions nor the answers name a language
2. **Chosen** (R2, R3, R4)
   - Given an administrator picks Tiếng Việt and saves
   - When the application makes its next call
   - Then the answer carries `"write_language": "vi"`, and a new connection's
     instructions say stored text is written in Vietnamese with all accents
3. **Saving the time zone** (R2, R6)
   - Given an organization that chose nothing
   - When an administrator changes only the time zone
   - Then no language is sent and the organization still has chosen nothing
4. **Mark in the request** (R2)
   - Given a settings writer
   - When the request carries `language_chosen`
   - Then it is ignored
5. **Two organizations** (R3)
   - Given one chose `vi` and the other chose nothing
   - When each one's connection calls a tool
   - Then only the first is told a language
6. **Mail about one of several organizations** (R7)
   - Given a person with no language of their own, in one organization that chose
     `vi` and one that chose `en`
   - When each one sends its owner a notice
   - Then the first is in Vietnamese and the second in English
7. **Without the permission** (R6)
   - Given a member who cannot change settings
   - When they open General settings
   - Then they read the language; a PATCH by them answers 403

## Permissions and isolation

- Who may do it: the existing gate of `PATCH /settings/general` (team
  administrator with settings write). No MCP tool changes the language.
- Data scope: not affected; the language is an organization setting every
  member may read.
- Another organization: the value is read from the organization of the
  connection's own grant or key, in the same read as its name and AI policy.
- What could be abused, and what stops it: the value is a code from a fixed
  list, and the sentence is built from a fixed table of names, so no text
  written by people enters the trusted instructions through it.
- Audit: the existing `tenant.settings_updated` entry records the change.

## Data

- Migration: none; `language_chosen` is a key of the settings document.
- Existing data: unchanged. Organizations that never chose stay silent.
- Size: one code per organization; no new query.

## Interface

- `GET/PATCH /api/v1/tenants/{tenant}/settings/general`: answers carry
  `write_language` when chosen.
- MCP tool answers: `{"untrusted_data":{"organization":"Example Shop"},"write_language":"vi"}`.
- General settings: field "Language", under it "What AI writes here, and mail
  to people who have not chosen a language."

## Out of scope

- A per-person language for stored text.
- A check that the stored text really is in that language.
- Offering Japanese, Korean or Chinese while the interface and mail are not
  written in them.

## Open questions

| Question | Answer |
|---|---|
| Where in the instructions? | Before the sentence about `about_connection`: past the first 512 characters and before a client's cut. |

## Tests

| Requirement | Test |
|---|---|
| R1 | `pkg/domain/tenant` TestWriteLanguage |
| R2 | `tests/unit` TestTenantSvc_UpdateGeneralSettings_LanguageChosen, TestTenantHandler_GeneralSettings_LanguageMark |
| R3 | `internal/infra/http/handler` TestWriteLanguage_EachAnswerNamesItsOwn, _DataBlockUnchanged, _ChangeSeenAtTheNextCall, _WithoutAName, _AboutConnection |
| R4 | `internal/infra/http/handler` TestWriteLanguage_Instructions |
| R5 | `internal/infra/http/handler` TestWriteLanguage_ComesWithThePolicyRead and the existing tool list size test |
| R6 | web `general-settings-language.test.tsx`, `general-save-plan.test.ts` |
| R7 | `internal/app/auth` TestOrganizationNoticesUseThatOrganizationLanguage, TestLocaleResolverPrecedence |
