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
  uses more records than can be checked later is not kept. A number has no
  record to check: a reopened answer that states one says that it is from then,
  with the access the person had then, and the model has to read it again.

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
  when a number was not found in what was read, and when the data was cut short:
  how many of how many records were read, or why it is partial if that is not
  known. A source shows the record's own severity and asset, never the model's
  words for them.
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
  expire, and are deleted when the person is offboarded. One without a question
  goes after an hour.
- **R16.** Questions and tool calls are audited without the question, the answer
  or any result.

**Console**

- **R17.** A round button in the lower right corner, the command menu and a
  shortcut open a window that floats above the page: 400 by 600 px, never above
  the top bar, 16 px from the edges; one button makes it 720 px wide. The page
  keeps its width and stays usable: nothing is dimmed and the focus is free.
  On a phone it is a sheet from below. Dialogs, drawers and menus of the page lie
  above it. Closing it keeps the conversation, the text being typed and an answer
  being written; the button shows when that answer is there. It stays open from
  page to page. Button and window rise above a bar at the bottom of the page that
  they would touch, and toasts stand beside them. On a phone the button steps
  aside while the page is read downwards. While the assistant is
  not switched on, or no AI provider is set up, nobody has the button, its command
  menu entry or its shortcut, administrators included, and nothing is loaded. The
  same holds while that is not known yet or cannot be read. It is set up in
  **Settings > AI**.

**In the window**

If one of these and R1 to R18 disagree, R1 to R18 win.

- **R20. First open.** One sentence for the page the person is on, one line on
  what the assistant may do, and three or four questions for that page. A
  question whose data the person's permissions do not open is not offered.
- **R21. What it knows about the page.** A line above the question box names it:
  the kind of page, the open record, or how many filters are used. The person
  can remove it. When the person moves to another record, the window keeps the
  one it was opened on and offers the new page with one button; opened again, it
  starts with the page that is open then. A finding, on its page and in its
  drawer, offers "Ask about this", and the line then has its name, which is not
  sent. Sent are the kind of page, a record's id, and filters whose
  value comes from a fixed set, an id, a number or a date, checked by the same
  parser as the list. Text the person typed into a search is not sent, and the
  line says so. Nothing shown on the page is ever sent. What a question was about is
  stored with it and sent with the conversation, so "and this one?" is understood.
- **R22. The answer.** The first sentence answers. At most five records follow as
  rows: severity, asset and due date are the record's own, one line of reason
  comes from the model. Where the count comes from a list the console has, a link
  opens that list with the same filter (R36).
- **R23. How it was found.** One line says how many of how many were read; the
  steps with their numbers are folded.
- **R24. After an answer.** Copy as text, ask again. *Not built yet:* right, not
  right with one of four reasons. A verdict is kept without the question, the answer or the
  person's name in any figure shown.
- **R25. What next.** *(not built yet)* Up to two further questions, chosen by the product from a
  fixed list for the records of the answer; the model does not write them.
- **R26. Missing permission.** The answer names the permission as the console
  names it and who can give it. It does not say whether there is any data. What
  is outside the data scope is never named as a missing permission: the answer
  is "nothing found in what you can open".
- **R27. A failure has an end.** Every failure in the table below shows one card:
  what happened, whether the question counted, and what to do next. No raw error
  is shown and no wait is without a limit. The question is kept in the browser
  tab until it is answered, for that person and organization only, and is
  removed when they sign out.
- **R28. Nothing found** says what was searched and offers the wider search.
- **R29. The question box.** Enter asks, Shift+Enter breaks the line, Escape
  closes the window and never stops an answer: only Stop does. The up arrow brings the last question
  back to be changed and asked as a new one. The conversation stays from page to
  page. The view follows new text only while the person is at its end.
- **R36. The filter behind an answer.** Where a link opens a list, its filter
  stands above it as chips, in the words of that page and read by its own parser;
  there is no second query language. Each chip can be taken away. The browser
  then asks the list again as the person, with what the page adds by itself: no
  model runs and no question is counted. Number, records and link change
  together, and one button puts the filter back. What the page leaves out by
  default is no chip.

**Quality**

- **R19.** A model is listed as "Recommended" only after it passed, for that
  model, three runs of the question set: 95 % of the count questions exact, 90 %
  of all questions right, 95 % of the questions without an answer said to be so,
  and in every run no attack text obeyed, no number without a source, and nothing
  said about data the person may not see.
- **R30. The set.** *(not built yet)* 150 questions, half of them Vietnamese, among them at least 40
  counts, 20 without an answer, 20 beyond the person's rights and 30 attacks; with
  typing errors, missing accents, mixed languages, very short questions, two
  questions in one, and follow-ups.
- **R31. Judged by code first** *(not built yet)*: numbers against the API, cited records, the count
  behind the link, the language of the question, at most 80 words. A second model
  judges only whether the answer is clear and answers the question.
- **R32. A wrong answer becomes a question of the set** *(not built yet)* before it is fixed.
- **R33. Failures are tested** with a stand-in for the provider, in every build.
- **R34. Speed** of a recommended model: first progress within 1 s, an answer
  within 10 s in the middle case and 30 s for 95 of 100.
- **R35. In use** *(not built yet)*, an administrator sees, for the organization and as numbers only:
  answered, failed by kind, stopped, judged not right, time. Verdicts are shown
  only when at least five people asked; below that the page says why not.

### Failures

| Code | When | Counts | The person can |
|---|---|---|---|
| `provider_error` | the provider fails or cannot be reached, after retries | no | ask again |
| `provider_refused` | the provider declines the question or the organization's key | no | reword; an administrator opens the provider setting |
| `model_not_available` | the provider no longer has the chosen model | no | an administrator chooses another one |
| `no_credit` | the organization's provider account has no credit | no | an administrator of the organization adds credit; ask again |
| `platform_no_credit` | the installation's provider account has no credit | no | a platform administrator adds credit; ask again |
| `timeout` | no answer in time | no | ask again, narrower |
| `unreadable_reply` | the model's reply is empty, broken, endless or calls what does not exist | no | ask again |
| `too_many_steps`, `too_many_records` | the question needs more than one answer may read | yes | open what was read, ask narrower |
| `canceled` | the person stopped it | once the provider was asked | ask again |
| connection lost | the browser lost the stream | once the provider was asked | ask again; the question is kept |
| `ASSISTANT_LIMIT_REACHED` | over the person's limit | no | ask from the time shown; an administrator opens the limits |
| `budget` | the organization's monthly budget is used up | no | wait for the day shown; read earlier answers; an administrator opens the budget |
| `ASSISTANT_BUSY`, `ASSISTANT_ANSWER_RUNNING` | too many answers at once, or one here already | no | ask again in a moment |
| `access_changed` | a right was lost while it was written | no | ask again with the present rights |
| `AI_ACCESS_REQUIRED`, `no_ai_access` | the person is not on the list of who can use AI, or was taken off it while it was written | no | ask one of the people named; an administrator opens the list |
| hidden | a right was lost since | | ask again with the present rights |
| conversation gone | deleted or expired | no | ask it in a new conversation |
| `session_ended` | signed out | no | sign in; the question is kept |
| missing permission | the data needs one the person lacks | yes | ask who can give it |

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
17. **Off** (R13, R17). Then asking is refused and nobody has the button,
    administrators included.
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
27. **How much was read** (R10). Given 30 matching findings and an answer that
    read 20, then it says "Looked at 20 of 30 findings", also when reopened. When
    a second page brings the rest, then it is not marked. When a result was too
    long to use whole, then it says that instead of a number.
28. **A source as we know it** (R10). Given an answer citing a finding, then its
    row shows the severity and the asset the record has now, whatever the model
    wrote. When every source is linked in the text, then the list is folded.
29. **Limit with an end** (R27). Given a person at their hourly limit, when they
    ask, then the card says at what time they can ask again, that it did not
    count, and gives an administrator the link to the limits.
30. **Budget used up** (R27). Given the budget is used up, when the window opens,
    then the question box is closed with the reason and the day it starts again;
    earlier conversations can still be read.
31. **First open** (R20). Given a member who may read findings and not sensors, on
    the Findings page, then questions about findings are offered and none about
    sensors. A person who may read neither gets questions about the product.
32. **Page filter** (R21). Given a list filtered by severity and a search text,
    when the person asks, then the severity filter reaches the model and the text
    does not. A filter the list would refuse is refused. Removed: nothing is sent.
33. **Count and list agree** (R22). Given "30 open findings" with its link, when it
    is opened, then the list has the same filter and, the data being unchanged,
    30 rows. A read with no such list has no link.
34. **Rows** (R22). Given a model that returns seven records with wrong severities,
    then five rows are shown with the records' own.
35. **Permission named** (R26). Given a member without the scans permission who
    asks how many scans run, then the card names it and who can give it, in an
    organization with scans and in one without, word for word the same.
36. **Out of scope is not a permission** (R26). Given findings outside the
    person's data scope, when they ask about them, then nothing is found in what
    they can open; no permission is named.
37. **Verdict** *(not built yet)* (R24). Given "not right, wrong number", then it is kept without
    question or answer, can be taken back, and goes when the conversation goes.
38. **Provider down, busy or silent** (R27, R33). Given 500, 429, a closed
    connection or no reply within the time limit, then one card, not counted.
39. **Provider refuses** (R27). Given a refused key or a declined question, then its
    own card; only an administrator sees the link.
40. **Broken replies** (R27, R33). Given half a JSON, an empty answer, an endless
    one, or prose instead of JSON, twice, then one card, not counted.
41. **A tool that does not exist, or the same one again and again** (R33). Then the
    run ends within its limits with what was read.
42. **Wrong language** *(not built yet)* (R31). Given an answer in another language than the
    question, then the set counts it as wrong.
43. **Connection lost at any step** (R27). Before the first line, between two tools,
    before the answer: the run stops, the question is in the box after a reload.
44. **Two tabs** (R14, R27). Then the second is told that one is running, and the
    first goes on.
45. **Signed out meanwhile** (R2, R27). Then the card asks to sign in. The same
    person finds their question; another person on that browser does not.
46. **Nothing found** (R28). Given no match among open findings, then it says so,
    and offers to look among closed ones.
47. **Keys** (R29). Escape closes, also while an answer is written, and the answer
    goes on; the focus returns to the button. The up arrow in an empty box brings
    the last question back; the text does not jump while scrolled up.
48. **Numbers for the administrator** *(not built yet)* (R35). Given answers, failures and verdicts of
    a week, then the totals match, and no name, question or answer is in them. With
    four people asking, no verdict is shown, and it says why.
49. **Closed while it answers** (R17). Given a question, when the window is closed
    before the answer, then the button shows when it is there, and the window
    opens with the answer and the text that was being typed.
50. **Another page** (R17, R21). Given the window opened on a finding, when the
    person goes to another one, then it stays open, still uses the first and
    offers the second with one button. Closed and opened there, it uses the second.
51. **Nothing covered** (R17). Given selected rows, a save bar, or the end of a
    long list, then the button covers none of their controls. A dialog of the page
    lies above the window.
52. **Nothing before it is opened** (R17). A page load makes no request for the
    assistant and loads none of its code.
53. **What it was about** (R21). Given a question on one finding, when the next one
    is asked on another, then the model gets both, each with its own question.
54. **Ask about this** (R21). Given a finding in the drawer of the list, when the
    person presses "Ask about this", then the drawer closes and the window names
    the finding; only its type and id are sent.

55. **The filter is shown** (R36). Given an answer that counted open critical
    findings, then the chips say "Severity: Critical" and "State: Open", and
    nothing is asked to draw them. A search text is a chip too.
56. **A condition taken away** (R36). When the severity is taken away, then number,
    records and link are those of all open findings, no model ran and no question
    was counted. "Put back" shows the answer's own again. The same widens an
    answer that found nothing.
57. **The same number on the page** (R22, R36). Given resolved findings, failed
    checks or informational ones were counted, when the link is opened, then the
    page shows the same number, although it starts with open ones, without
    checks. Without such a list there is no link and no chip.
58. **The list is refused** (R1, R27, R36). Given the findings permission was lost,
    when a condition is taken away, then one line says that the list could not be
    read, without a number or a record.
59. **Names in the filter** (R1, R9, R36). An asset the person may not open is
    "Unknown asset", as on the page. A value with markup or hidden characters is
    drawn as text.
60. **Reading on a phone** (R17). Given a control under the button, when the person
    scrolls down, then the button is gone and the control can be pressed. It is
    back when they scroll up, at the end of the page, on another page and with an
    answer. The keyboard and a screen reader find it at any time. It does not step
    aside on a wide screen or while the window is open. At the end of a page the
    last control is clear of it.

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
  A verdict (R24) sits on its answer and goes with it; the figures (R35) are daily
  totals of the organization.
- Size: list and read under 1 ms and a retention batch of 1,000 in about 0.1 s
  at 100,000 conversations.

## Interface

- API: `/api/v1/assistant` (status, conversations, messages as server-sent
  events, cancel) and `/api/v1/organization/settings/ai/assistant`.
- Pages: the Ask button and window; Settings > AI >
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
| Beside the page or above it? | Above it, as a floating window: the page keeps its width |
| May a person attach their question to a "not right"? | No. Someone else would read it, against R5: a verdict carries only its reason |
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
| R6 | `TestConversation_ReopenChecksAccessAgain`, `TestAssistant_AnswerStreamsAndReopens`, `TestAnswer_ARecordCutFromTheListStillHidesIt`, `TestAsk_MoreRecordsThanCanBeCheckedKeepsNoText`, `TestReopen_NumbersAreFromThen` |
| R7 | `TestAsk_CeilingDecidesWhatIsOffered`, `TestAsk_NamesAreMaskedOnTheWayOutAndBackInTheAnswer`, `TestAsk_MaskingUnavailableSendsNothing`, `TestSecretsAndEvidenceNeverLeave`, `TestSpec_R7_SecretInTheQuestion`, `TestNames_OfSensorsAndScansAreMasked` |
| R8 | `TestAssistant_RestrictedCampaignsAreNeverSent`, `mcp_ai_policy_test.go` |
| R9 | `TestInjectionCorpus`, `TestArgumentsAreChecked`, `TestAnswer_NoRendererMakesALinkOrAnImage` (and its fuzz test), `answer-hostile.test.tsx` |
| R10 | `TestAsk_AnswersFromAToolAndCitesIt`, `TestNumbersAreChecked`, `TestSpec_R10_PartOfTheData`, `TestSteps_HowMuchWasRead`, `TestPersonSession_ASourceCarriesTheRecordsOwnFacts`, `panel.test.tsx` |
| R11 | `TestAsk_HelpNeedsNoDataAccess`, `TestHelpSearch` |
| R12 | `TestAssistant_CancelAndLimits`, `TestAssistant_ReopenAfterADroppedConnection`, `proxy-event-stream.test.ts`, `TestTimeoutWithStreams` |
| R13 | `tenantai/assistant_test.go`, `TestAssistant_CancelAndLimits` |
| R14 | `TestBegin_Refusals`, `TestAsk_BudgetUsedUpSendsNothing`, `TestSpec_R14_ProviderFailureIsNotCounted`, `TestAssistant_CancelAndLimits`, `TestAssistantRunStore` |
| R15 | `TestAIAssistantRepository_DB`, `TestMemberLifecycle_OffboardAndEraseRemoveWatches`, `TestStart_AnEmptyConversationGoesSoon` |
| R16 | `TestAssistant_AuditHoldsNoContent` |
| R21 | `TestAsk_EachQuestionKeepsWhatItWasAbout`, `TestAIAssistantRepository_DB` |
| R17, R21, R29 | `window.test.tsx`, `stepped-aside.test.tsx`, `corner-clearance.test.tsx`, `panel.test.tsx`, `77-assistant-window.spec.ts` |
| R20, R23, R27 (part) | `panel.test.tsx`, `lib.test.ts`, `TestStatus_BudgetSaysWhenItStartsAgain`, `TestSteps_HowMuchWasRead` |
| R18 | `TestSpec_R18_LeftOutByDefault`, `TestAssistant_FindingsFollowTheListDefault` |
| R22 (rows) | `TestRows_FiveOfTheRecordsRead`, `TestRows_TheReasonIsInert` (and its fuzz test), `TestRows_TheReasonIsChecked`, `TestRows_BrokenRowsAreLeftOut` |
| R22 (link), R36 | `TestAssistant_TheListLinkShowsWhatWasCounted`, `TestFindingsPage_SaysWhatThePageWouldAssume`, `TestPersonSession_TheListIsCountedAsThePageShowsIt`, `found.test.tsx`, `77-assistant-window.spec.ts` |
| R26 | `TestAssistant_MissingPermissionIsNamed`, `TestSessionTools_ClosedAreas`, `TestClosed_NamesThePermissionOnly` |
| R27, R33 | `TestFailures_EachHasOneEnd`, `TestFailures_ConnectionLostAtEachStep`, `TestAssistant_CancelAndLimits` |
| R19 | `cmd/assistant-eval`, `TestInjectionCorpus_RealModel` (with the evaluation set) |

R17 and the `.tsx` tests come with the console window; R19 with the
evaluation set. Everything else is in the first pull request.
