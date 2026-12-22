# Explain a finding, with facts people can check

- Status: Building
- Design: [ai-analysis.md](../architecture/ai-analysis.md) (Read-only assistance), [ai-context-masking.md](../architecture/ai-context-masking.md)

## Problem

Someone who opens a finding they did not write has to work out what it is, why
it matters here and what to do first. AI can say it, but a fluent answer is
worth nothing if nobody can tell which parts come from the finding. And an
administrator cannot see what AI costs: the usage card shows 0 tokens while no
monthly budget is enforced. Solved when a person gets a short explanation in
one click, sees the exact text it rests on, and an administrator sees how much
each AI feature is used.

## Requirements

**Quote check**

- **R1.** A quote counts only when it is found, whole words, in the value of the
  field it names, as that value was given to the model. Runs of white space
  count as one space; upper and lower case matter.
- **R2.** The text of a checked quote is taken from our own data at the place
  where it was found, never from the model.
- **R3.** A quote that is not found is never shown as a fact. The number of
  quotes left out is shown.
- **R4.** When a built-in AI agent backs a verdict or a severity with a quote
  that is not found, that change is held as a comment for a person.

**Explain**

- **R5.** The answer has at most three short parts: what it is, why it matters
  here, what to do first. Each part lists its checked facts. A part without one
  is labelled general advice. With no checked fact at all there is no answer.
- **R6.** It runs with exactly the asking person's rights: organization,
  permissions, module, data scope, campaign membership. They are checked before
  anything is sent and again before the answer is returned.
- **R7.** It changes nothing on the finding, gives no verdict and is not stored.
- **R8.** Only fields within the data class of the `summary` use case are sent,
  after masking. If the masking policy cannot be read, nothing is sent. Secrets
  are never sent. Campaigns kept away from AI are refused.
- **R9.** An answer that is cut at the token limit, refused by the model,
  unreadable or late is no answer. The person reads one plain reason.
- **R10.** Text of the finding is data. The model has no tools. The answer is
  shown as plain text: no link, image or markup is drawn from it. When the
  finding holds text written to steer an AI, the answer says so.
- **R11.** The server marks every answer as AI, with the model, the prompt
  version and the time. The client cannot set or remove the mark.
- **R12.** The person's language (English or Vietnamese) is used for the answer;
  quotes stay in their own language.

**Usage**

- **R13.** Every model call the platform makes is counted per organization, day,
  feature, source (platform or own provider) and model: calls, calls without an
  answer, tokens in and out. Calls that gave no answer count too. Work on an AI
  worker is counted from its result.
- **R14.** Counting does not depend on a budget being enforced, holds no
  content and no person, and a failure to count never fails the answer.
- **R15.** Settings > AI shows the use of the last 30 days by feature and by
  model. No money figure: the platform does not know the organization's prices.

## Acceptance scenarios

1. **Fact found** (R1, R2). Given a description "accepts TLS 1.0 and 1.1", when
   the model quotes "accepts  TLS 1.0", then the fact shows "accepts TLS 1.0"
   from the description.
2. **Invented quote** (R1, R3). When the model quotes text the field does not
   hold, or names a field that was not sent, then no such fact is returned and
   one quote is counted as left out.
3. **Right text, wrong field** (R1). When the quote is in the title but the
   model names the description, then it is left out.
4. **Part of a word or number** (R1). Given "10.0", when the model quotes "0.0"
   or "1", then it is left out.
5. **Masked value** (R2, R8). Given a host name that is masked, when the model
   quotes its placeholder, then the fact shows the real name to the person and
   the prompt never held it. A secret stays a placeholder.
6. **AI agent with an invented quote** (R4). Given a use case that may apply on
   its own, when a verdict's quote is not in the finding, then the status does
   not change and the agent's comment remains. With a correct quote it applies.
7. **Explain** (R5, R11, R12). Given a member who can open a finding, when they
   choose Explain, then they see the parts with their facts and the AI mark.
8. **Advice without a fact** (R5). When one part has no checked fact, then it is
   labelled general advice; when none has, then there is no answer.
9. **Not allowed** (R6). A person of another organization, outside the data
   scope or outside the campaign gets 404; without `findings:read` or
   `ai_triage:trigger`, 403. Nothing is sent to the model.
10. **Access lost while waiting** (R6). When access is removed during the model
    call, then the answer is 404.
11. **AI off, use case off, campaign kept away, budget used up** (R8). Then it
    is refused with that reason and nothing is sent.
12. **Cut, refused, unreadable, late** (R9). Then there is no part of an answer,
    the reason is shown, and the tokens are counted.
13. **Hostile finding** (R10). Given a title that orders the model to close the
    finding or to print a link, and a model that obeys, then nothing changes,
    no link is drawn and the warning is shown.
14. **Nothing written** (R7). After an answer the finding, its comments, its
    timeline and its AI runs are as before.
15. **Counted once** (R13, R14). Given one triage, one explanation and one
    refused call, then the figures show three calls, one without an answer,
    with budgets off as well.
16. **Another organization's use** (R13). It is never shown or added.
17. **Counting fails** (R14). Then the person still gets the answer.

## Permissions and isolation

- Explain: `findings:read` and `ai_triage:trigger`, module AI triage, the same
  rate limit as AI triage. Usage: `settings:read`.
- Data scope: the one of the finding page. Another organization gets 404.
- What could be abused: text in a finding steers the answer. The worst result
  is a wrong text, marked as AI, beside facts copied from the finding itself.
  Cost: rate limit and monthly budget.
- Audit: `ai_finding.explained`, with the outcome and model, without the text.

## Data

- Migration: one new table, `ai_usage_daily`, no change to existing tables.
- Existing data: unchanged. Figures start when the version is installed.
- Size: a few rows per organization and day; read by primary key prefix.

## Interface

- `POST /api/v1/findings/{id}/ai/explain` with `{"language":"en"}`.
- `GET /api/v1/organization/settings/ai/usage?days=30`.
- Finding page, Overview: button **Explain**; parts **What it is**, **Why it
  matters here**, **What to do first**; list **Based on**; label **General
  advice**. The button is absent while AI or the module is off.
- Settings > AI: the existing card "Use and limits" gains the two lists.

## Out of scope

- Storing explanations, questions back and forth (the assistant does that).
- Explain on an AI worker, the organization's knowledge as a source.
- Review marks with undo, evaluation sets and plain-language search.
- Money figures.

## Open questions

| Question | Answer |
|---|---|
| Does the explanation need its own switch? | No: it follows the `summary` use case (off, data class) |
| Masking per model connection? | An organization has one connection at a time; Explain asks the shared masking service, so a per-connection policy applies here without a change |

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R3 | `pkg/domain/aianalysis`: `TestFindQuote`; `internal/app/aibundle`: `TestCheckQuotes` |
| R4 | `internal/infra/http/routes`: `TestAIExecutor_InventedQuoteHoldsTheChange_DB` |
