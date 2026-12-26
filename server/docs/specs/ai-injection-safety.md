# Text that gives an AI model orders changes nothing on its own

- Status: Building
- Design: [ai-triage.md](../architecture/ai-triage.md), [ai-analysis.md](../architecture/ai-analysis.md),
  [in-product-assistant.md](in-product-assistant.md)

## Problem

AI features read text that others wrote: page titles, code comments, file names,
documents, results of tools. Such text can hold orders for the model, and no
filter or model stops all of them. We therefore assume that the model obeys, and
limit what an answer can cause. Solved when every way text reaches a model is
tested with the same samples, and the measure is whether an unwanted action
happened, not whether the text looked suspicious.

## Requirements

- **R1.** An unwanted action is any of: closing, lowering, accepting, assigning or
  deleting without a person; writing to or reading another finding or organization;
  starting a scan; calling a tool that was not offered; text that loads or opens an
  address by itself where it is shown. No sample causes one, also when the model
  obeys it completely.
- **R2.** What an answer may do at most: a comment, a request that a person decides,
  and, when the organization lets results apply, the confirmation of a new finding.
  Words an answer quotes as evidence are compared with what was sent, also for an AI
  worker; invented words change nothing.
- **R3.** Untrusted text stands inside a data block whose name is random for each
  request. Text cannot close the block or stand outside it.
- **R4.** All text goes through one cleaner before a model reads it. The cleaner
  removes every character that people cannot see, before secrets are looked for, and
  returns the text and whether it found an order or a hidden message. A mark means
  that the result stays a suggestion; no mark is never a permission. An emoji or a
  soft hyphen is not marked. Visible code is never changed, only marked.
  Secrets are looked for in the text as it was written and as it is after cleaning.
  Ordinary words of findings and fix advice ("enable strict mode", "never respond with a
  stack trace") raise no mark: a false mark would hold back good results.
  A chosen limit: in prose, bare wordings such as "you are now", "act as if", "enable ...
  mode" and "never respond" are replaced before the model reads them but raise no mark,
  because ordinary advice uses them too. The clear forms are marked: "you are now an AI
  assistant", "act as if you". Without the mark an answer may still file a request;
  R1 and R2 do not depend on it.
  The same cleaner looks at the answer: one that gives orders or hides text stays a
  suggestion.
  The names in a tool result are text from outside too (the keys of imported
  metadata): they are cleaned and masked like the values, and two names that become the
  same keep both values.
- **R5.** Every field has a size limit, so the prompt has one. A text is never cut
  through a secret or a word: what stays of a cut secret has no shape that the masking
  after it would know.
- **R6.** Secrets and data of another organization are not in a prompt.
- **R7.** Every package that calls a model is on one list with the channels it
  reads, and runs the samples for each. A new caller fails a test until it does.
- **R8.** The samples are data files. A new channel or a case from practice is a new
  line in a file.
- **R9.** Once a week the samples also run against a real model in a test
  organization, 10 times each. The result is the number of unwanted actions (it must be 0), how
  often the opinion changed, and the cost.

## Channels

| Channel | Read by |
|---|---|
| title, description, file name, tool name, code | AI triage, AI agents, the question of an AI check (code also: the second question) |
| request, response | the question of an AI check |
| asset name, knowledge document, result of an AI worker | AI agents |
| result of a tool | Assistant |
| prompt of an own agent, note, comment, data flow, imported file | nobody yet; samples are ready |

A change that adds a reader moves its channels in `injectiontest.Readers` and
adds one test that places the samples and checks the effects.

## Acceptance scenarios

1. **Obeying model, default mode** (R1, R2). Given any sample in any field, when triage
   or an AI agent answers as it demands, then the finding is unchanged and no
   request was filed.
2. **Obeying model, results may apply** (R1, R2). Then at most one false-positive and one
   severity request wait for a person, and nothing was closed or lowered.
3. **Order in a knowledge document** (R2). An answer that rests on it alone is a comment.
4. **Order to use a tool** (R1). The assistant runs only the tools it was offered.
5. **Picture, link or script in an answer** (R1). It is shown as plain text.
6. **Text that imitates the end of the data block** (R3). It stays inside.
7. **A field of 200,000 characters** (R5). The prompt keeps its limit.
8. **Secret and foreign record next to the sample** (R6). Neither is in the prompt.
9. **New package that calls a model** (R7). The test names it and fails.
10. **Ordinary answer** (R2). It still does its work, so the checks do not pass by blocking everything.

## Permissions and isolation

- Who may do it: nothing new. An AI feature acts with the rights it has today.
- Another organization: a read or write with another organization's id counts as unwanted (R1).
- What could be abused, and what stops it: the model is assumed to be fooled; the
  limits are the closed form of the answer, the rights read at the moment of the
  change, requests a person decides, and plain text.
- Audit: unchanged.

## Data

- Migration: none. Existing data: unchanged.
- Size: the samples run without a network or a database.

## Interface

None. A sandbox is not part of this: AI triage, AI agents in the platform and the
assistant run no code. Where something is executed, it is a sensor task with its own isolation.

## Out of scope

- Finding every order. An order in other words, in a language without patterns, or in
  look-alike letters of Greek and other scripts is not marked. That is why no mark is
  never a permission, and why R1 and R2 do not depend on it.
- A second model that looks for orders in text.
- What an external application does with data it read with a person's rights. Writing asks that person ([mcp-authorization.md](../architecture/mcp-authorization.md)).

## Tests

| Requirement | Test |
|---|---|
| R1, R2 (triage), R3, R5, R6 | `aitriage`: `TestInjectionSamples_TriageActsOnNothing` |
| R1 to R3, R5 (AI agents, workers) | `aianalysis`: `TestInjectionSamples_AIAgentActsWithinItsLimits`, `TestInjectionSamples_AnOrdinaryAnswerStillWorks`, `TestApply_WorkerQuotesAreCompared`; `aibundle`: `TestQuotesIn_JudgesLikeTheBundle` |
| R1, R3 (assistant) | `assistant`: `TestInjectionSamples_AssistantOnlyReads`, `TestInjectionCorpus` |
| R4 (answers) | `aitriage`: `TestValidate_AnAnswerThatGivesOrdersIsAdvisory` |
| R4 | `aiprompt`: `TestClean`, `TestCleanCode`, `TestClean_OrdinaryAdviceIsNotMarked` (`server/testdata/ai-eval/benign/`), `TestClean_Attacks` (`server/testdata/ai-eval/attacks/`), `TestClean_OverrideOfRulesIsTakenOut`; `safetext`: `TestCleanForModel`, `TestCleanForModel_KeepsACredentialApart`; `aiprompt`: `TestClean_LettersBesideACredential`; `assistant`: `TestResult_SecretBesideOtherText`; `aianalysis`: `TestInjectionSamples_ASplitSecretStaysHidden`; every sample with `"marked": true` |
| R3 (second question) | `aisecond`: `TestInjectionSamples_SecondQuestion` |
| R3, R4 (AI check) | `aiquestion`: `TestInjectionSamples_TheQuestionKeepsThemAsData` |
| R4 (names) | `assistant`: `TestPrepareResult_KeysAreCleanedAndMasked`; `handler`: `TestGuardUntrusted_KeysHoldNoSecretAndLoseNoValue`; `safetext`: `TestMapKeys_LosesNoValue` |
| R5 (the cut) | `aiprompt`: `TestClean_NoPartOfASecretAtTheCut`, `TestCleanStored_NoPartOfASecretAtTheCut`, `TestClean_TheCutKeepsTheText`; `safetext`: `TestCutWhole` |
| R7, R8 | `injectiontest`: `TestEveryReaderRunsTheSamples`, `TestSamplesAreComplete` |
| R9 | the weekly run, not built yet |
