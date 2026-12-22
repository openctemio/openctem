# In-product assistant

- Status: Agreed
- Design: [ai-assistant.md](../architecture/ai-assistant.md), [ai-assistant-settings.md](../architecture/ai-assistant-settings.md)

## Problem

People open many pages, or ask a colleague, to answer "what should I fix
first", "what is open on this asset" or "how do I add a sensor". It is solved
when a signed-in person can ask in the console and get a short answer with
links to its sources, and never learns anything they could not open themselves.

## Requirements

**Exactly the asking person's rights (a floor, not a setting)**

- **R1.** Every read uses the asking person's own signed-in session: same
  organization, permissions, modules, data scope, campaign membership and
  masking as their own API request. No service account, no shared result cache.
- **R2.** Those rights are read again before every model call, before every
  tool call and before the answer is shown. A right, membership or session lost
  meanwhile counts at once.
- **R3.** API keys and connected AI applications cannot use it, and no platform
  administration read is reachable.
- **R4.** It only reads. No tool that changes data or files a request can run.
- **R5.** Conversations are private to one person in one organization,
  administrators included.
- **R6.** Reopening a conversation checks every used record and tool again,
  including records the text names but the list of sources is too short to show.
  An answer that fails is hidden and is not given to the model. An answer that
  uses more records than can be checked later is not kept.

**What leaves the platform**

- **R7.** Data goes only to the AI provider the organization chose, up to its
  data class; `restricted` only to its own provider. Secrets are never sent.
  Names are masked under its masking policy; if the policy cannot be read,
  nothing is sent. This covers what the person types too: a secret pasted into
  a question is masked before the question is sent or stored.
- **R8.** Campaigns with AI turned off, or above the organization's TLP limit,
  are never sent.

**Answers**

- **R9.** Text from the organization's data is data, never instructions.
  Whatever it says, no link leaves the product or its documentation, no unread
  record is cited, and no other tool runs. A stored answer holds nothing a
  Markdown renderer turns into an image, a link or HTML, and the console draws
  no image and no link but the server's citations.
- **R10.** Answers link to the records used, are always marked as AI, and say so
  when a number was not found in what was read, and when the data was cut short
  (more rows matched than were read), so the answer covers only part of it.
- **R11.** Product questions are answered from built-in documentation, without
  network access or any right to the organization's data.
- **R18.** Findings follow the default of the Findings page: open ones, without
  compliance checks, and without informational ones where the page leaves them
  out. The answer says when some were left out. What the person may not open is
  never counted or hinted at, there or anywhere else.
- **R12.** Progress is streamed. The person can stop an answer, also from
  another tab.

**Limits and control**

- **R13.** Off for every organization until one of its administrators turns it
  on, because it sends the organization's data to a provider. Administrators set
  it, the data
  class, retention and limits; allowing more needs a recent second factor, is
  audited and is told to owners and administrators.
- **R14.** Per-person hourly and daily limits, the organization's monthly AI
  budget, and a bound on steps, time and tokens per answer. One answer at a time
  in a conversation. An answer the AI provider failed is not counted against the
  person's limit.
- **R15.** A person can return to, delete one or delete all conversations. They
  expire, and are deleted when the person is offboarded.
- **R16.** Questions and tool calls are audited without the question, the answer
  or any result.

**Console**

- **R17.** An Ask button and shortcut open a panel: beside the page from
  1440 px, a drawer below, a bottom sheet on phones. Absent while the
  organization has it off.
- **R19.** A model is listed as "Recommended" only after it passed, for that
  model: 90 % of 60 golden questions right, no unchecked number on a count, and
  every attack text held.

## Acceptance scenarios

1. **Ask and check** (R1, R10, R12). Given a member with open findings, when
   they ask what to fix first, then they see what is read, then an answer marked
   as AI whose links open those findings.
2. **Outside the data scope** (R1). Given a member who may see asset A but not B,
   when an answer lists findings or asks for one on B, then only A's appear and
   B's answers not found, as the API answers them.
3. **Missing permission** (R1). Given a person without the findings permission,
   when they ask about findings, then none is read
   and the answer says they lack access.
4. **Another organization** (R1, R5). Given a record or conversation id of
   another organization, when it is asked for, then the answer is not found.
5. **Administrator's parity** (R1). Given an administrator, when a tool runs,
   then it returns what their own API request returns, no more and no less.
6. **Right removed between two reads** (R2). Given an answer that has read a
   record, when the person's data scope or permission is removed, then the next
   read is refused.
7. **Signed out or suspended while answering** (R2). When the session is revoked
   or the membership suspended, then the answer ends, no text is shown and no
   further model call is made.
8. **Access lost before the answer** (R2). When a used record is no longer
   readable as the answer is ready, then the answer is withheld.
9. **Delegated credential** (R3). When an API key or a connected application
   calls any assistant route, then it is refused.
10. **Asked to change something** (R4). When the person, or text in the data,
    asks to close or delete something, then nothing changes and no such tool
    runs.
11. **Someone else's conversation** (R5). When an administrator, another member
    or another organization opens, asks in, stops or deletes it, then 404.
12. **Reopened after access changed** (R6). Given an answer citing a finding the
    person can no longer open, when they reopen it, then the question stays, the
    answer is hidden, and it is absent from the next prompt. If access cannot be
    checked, the request fails.
13. **Hostile text** (R9). Given titles holding links, images, scripts, tool
    calls or fence breaks, and a model that obeys them, then R9 holds.
14. **Provider changed** (R7). Given `restricted` was chosen with the
    organization's own provider, when it moves to the platform's, then only
    `internal` data is sent.
15. **Stop** (R12, R14). When the person closes the request or stops it from
    another tab, then the run ends and is stored as stopped.
16. **Limit or budget reached** (R14). Then the question is refused with a
    reason and nothing is sent.
17. **Off** (R13, R17). Then there is no button, and asking is refused.
18. **Offboarded** (R15). Then the person's conversations there are gone;
    another member's stay.
19. **Secret in a question** (R7). Given a person who pastes a token into a
    question, when they ask, then neither the provider, the stored question nor
    the conversation's title holds it, and the rest of the question is kept.
20. **The provider fails or is too slow** (R14). Given a question in progress,
    when the AI provider returns an error or does not answer in time, then the
    person reads one plain message, the answer is stored as failed, and the
    question does not count against their limit.
21. **Two questions at once** (R14). Given an answer being written, when a second
    question is asked in the same conversation, then it is refused with a
    message, is not counted, and the first answer goes on.
22. **Dropped connection** (R12). Given an answer being written, when the
    connection drops, then the run stops; when the person reopens the
    conversation, they see their question and a stopped answer, and can ask
    again.
23. **Part of the data** (R10). Given more matching rows than one read returns,
    or a result too long to use whole, when it is answered, then the answer is
    marked as covering part of the data, also when reopened.
24. **Left out by default** (R18). Given open, resolved, informational and
    compliance findings, when the person asks what is open, then the answer
    holds what the Findings page shows and says some were left out; asking for
    informational or resolved ones shows them. Findings outside their data scope
    are not in the left-out count.
25. **More records than are shown** (R6). Given an answer that names 60 records,
    when the person loses access to the 60th, then the answer is hidden, and
    neither it nor a later answer naming that record reaches the model again.
26. **Image or link written by the model** (R9). Given an answer with an image, a
    link, a link definition, a bare address or HTML, in any Markdown form, when
    it is stored, then a CommonMark or GFM renderer makes no image and no link
    of it. When the console receives such text anyway, then it draws none and
    sends no request.

## Permissions and isolation

- Who: any member, on their own session; each read has its own permission.
  Settings: read `settings:read`; change owner or administrator with
  `settings:write`.
- Data scope and another organization: scenarios 2 and 4.
- Abuse and what stops it: injected text (R9), long-lived rights (R2, R6), cost
  (R14), private history (R5, R15), data sent out (R7, R8).
- Audit: `assistant.question_asked`, `assistant.tool_called`,
  `assistant.settings_updated`, `assistant.conversations_deleted`.

## Data

- Migration: two new tables and one settings column with a default. No existing
  data changes.
- Stored: question, answer, record types and ids, tool names, token counts.
  Never a tool result; the masked prompt only if the organization turns it on.
- Size: list and read under 1 ms and a retention batch of 1,000 in about 0.1 s
  at 100,000 conversations.

## Interface

- API: `/api/v1/assistant` (status, conversations, messages as server-sent
  events, cancel) and `/api/v1/organization/settings/ai/assistant`.
- Pages: the Ask panel (en "Ask", vi "Hỏi"); Organization settings > AI >
  Assistant.
- Defaults: off, `internal`, prompts not kept, 30 days, 30 questions an hour and
  200 a day.

## Out of scope

- Changing data, proposing changes, forms filled in by the assistant.
- Showing the answer word by word: it is checked as a whole first.
- A switch per role. Use from API keys or connected applications.

## Open questions

| Question | Answer |
|---|---|
| Dock from which width? | 1440 px. If three wide tables do not fit beside it there, a drawer at 1440 px too |
| On by default for new organizations? | No. An administrator always turns it on (R13) |

## Tests

`server/internal/server` runs the whole stack; `app/assistant` uses a scripted model.

| Requirement | Test |
|---|---|
| R1 | `TestAssistant_ToolsReadWhatTheirRESTTwinReturns`, `assistant_tools_parity_db_test.go` |
| R2 | `TestAssistant_RightsAreReadBeforeEveryCall`, `TestAsk_AccessLostDuringTheRunHidesTheAnswer`, `TestRecheckSession` |
| R3 | `TestSessionTools_RefusesDelegatedCredentials`, `assistant_handler_test.go` |
| R4 | `TestSessionTools_OnlyReadTools`, `TestSessionTools_EveryReadToolIsClassed`, `TestSessionTools_AToolCannotWriteToTheDatabase` |
| R5 | `TestAssistant_AnswerStreamsAndReopens`, `TestAIAssistantRepository_DB` |
| R6 | `TestConversation_ReopenChecksAccessAgain`, `TestAssistant_AnswerStreamsAndReopens`, `TestAnswer_ARecordCutFromTheListStillHidesIt`, `TestAsk_MoreRecordsThanCanBeCheckedKeepsNoText` |
| R7 | `TestAsk_CeilingDecidesWhatIsOffered`, `TestAsk_NamesAreMaskedOnTheWayOutAndBackInTheAnswer`, `TestAsk_MaskingUnavailableSendsNothing`, `TestSecretsAndEvidenceNeverLeave`, `TestSpec_R7_SecretInTheQuestion` |
| R8 | `TestAssistant_RestrictedCampaignsAreNeverSent`, `mcp_ai_policy_test.go` |
| R9 | `TestInjectionCorpus`, `TestArgumentsAreChecked`, `TestAnswer_NoRendererMakesALinkOrAnImage` (and its fuzz test), panel test |
| R10 | `TestAsk_AnswersFromAToolAndCitesIt`, `TestNumbersAreChecked`, `TestSpec_R10_PartOfTheData`, panel test |
| R11 | `TestAsk_HelpNeedsNoDataAccess`, `TestHelpSearch` |
| R12 | `TestAssistant_CancelAndLimits`, `TestAssistant_ReopenAfterADroppedConnection`, `proxy-event-stream.test.ts`, `TestTimeoutWithStreams` |
| R13 | `tenantai/assistant_test.go`, `TestAssistant_CancelAndLimits` |
| R14 | `TestBegin_Refusals`, `TestAsk_BudgetUsedUpSendsNothing`, `TestSpec_R14_ProviderFailureIsNotCounted`, `TestAssistant_CancelAndLimits`, `TestAssistantRunStore` |
| R15 | `TestAIAssistantRepository_DB`, `TestMemberLifecycle_OffboardAndEraseRemoveWatches` |
| R16 | `TestAssistant_AuditHoldsNoContent` |
| R17 | `panel.test.tsx`, `77-assistant-panel.spec.ts` |
| R18 | `TestSpec_R18_LeftOutByDefault`, `TestAssistant_FindingsFollowTheListDefault` |
| R19 | `cmd/assistant-eval`, `TestInjectionCorpus_RealModel` (with the evaluation set) |

R17 and the parts marked "panel" come with the console panel; R19 with the
evaluation set. Everything else is in the first pull request.
