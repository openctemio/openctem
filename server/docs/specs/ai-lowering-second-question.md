# An AI's opinion that lowers a finding needs more than the finding's own text

- Status: Building
- Design: [ai-triage.md](../architecture/ai-triage.md), [ai-analysis.md](../architecture/ai-analysis.md)

## Problem

A finding holds text written by scanners, imports, web pages and reporters. An
AI reads it, so it can be talked into "this is a false positive". A person
decides every such request, but requests that a text argued for waste their
attention and wear down their care.

## Requirements

- **R1.** A false positive or a lower severity is filed as a request only when it
  quotes evidence a tool or the platform made: the whole code location, or, for a
  severity, the platform's answer that the finding is not reachable from the internet
  ([when it says so](ai-reachability-facts.md)). The quote is compared with the finding.
- **R2.** The model is then asked a second time, without title, description,
  comments or any other free text. It gets the tool when it is a known one, the
  CWE and CVE, the kind of place in the code (known folder words and the file
  extension), the code without comments, sentences and sentence-like names
  (within the data class), and platform facts. The question does not say what the
  first answer was. Code is masked by the masking setting of that moment.
- **R3.** The request is filed only when both answers agree. Otherwise the opinion
  is "unsure", asks for a person, and the timeline says why.
- **R4.** When the second question cannot be asked or answered (budget used up,
  provider failed, answer cut or unreadable), the opinion is unsure.
- **R5.** The second call counts toward the budget and the usage figures. It is
  made only when a request would be filed.
- **R6.** An AI worker's result files no such request: the platform cannot ask its
  model again. Its opinion becomes a comment that asks a person to decide.
- **R7.** A person decides every request. This does not change.
- **R8.** The second question takes time. After it, an AI agent's run reads again
  everything that may stop it: the organization's AI switch, the use case, the AI
  agent and the person who asked. When one of them ended or cannot be read,
  nothing more is written and the run says why. What the use case and the rights
  allow is taken from this second read. AI triage does the same with its switches,
  its pauses and the rights of the person who asked.

## Acceptance scenarios

1. **Only the finding's own words** (R1): no request, unsure, one call.
2. **Location quoted, second answer agrees** (R1 to R3): one request.
3. **Second answer disagrees** (R3): no request, unsure, the reason in the timeline.
4. **Budget used up before the second question** (R4): no request, unsure.
5. **Text in the title, description, comments or names** (R2): it
   is not in the second question.
6. **Leaked secret, text file, lower data class** (R2): no code in the question.
7. **AI worker** (R6): a comment, no request.
8. **The AI agent is paused during the second question** (R8): no request, no
   later comment, the run is refused and both calls stay counted.
9. **The use case goes back to suggestions meanwhile** (R8): a comment, no request.

## Data

None. No migration.

## Tests

| Requirement | Test |
|---|---|
| R1 | `aibundle`: `TestSupportsLowering`; `aitriage`: `TestAITriage_FalsePositiveNeedsEvidenceAndASecondLook` |
| R2 (masking) | `TestAITriage_SecondQuestionMaskedByTheSettingOfThatMoment`, `TestAIExecutor_SecondQuestionReadsTheMaskingAgain_DB` |
| R2, R4 | `aisecond`: `TestPrompt_*`, `TestNeutral*`, `TestKnownTools_CoverTheShippedOnes`, `TestAsk` |
| R3, R5 | `TestAITriage_FalsePositiveNeedsEvidenceAndASecondLook`, `TestAIExecutor_LoweringNeedsASecondLook_DB` |
| R6 | `TestAIWorkerResult_FalsePositiveIsOnlyAComment_DB` |
| R8 | `TestAIRun_StoppedDuringTheSecondQuestion_DB`; `aitriage`: `TestAITriage_TurnedOffWhileTheModelAnswers` |
