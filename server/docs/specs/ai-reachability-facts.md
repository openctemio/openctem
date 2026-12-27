# The AI gets the facts the finding's page shows

- Status: Building
- Design: none

## Problem

The page of a finding says "Internet-facing, reachable from 1 entry point". The prompt about the same
finding said "Internet Accessible: false", because it printed only what a scanner had said, and no scanner
had said anything. The answer then argued from a fact that is not true. The analysis was also not told that
evidence is recorded, and concluded that there is none. Solved when an AI is told the same as the person
who reads the page, and "nobody said" is never told as "no".

## Requirements

- **R1.** One rule says whether a finding can be reached from the internet. It has three answers:
  reachable, not reachable, not known. Every AI prompt and the priority explanation use it.
- **R2.** Reachable: the asset is public, a source reached the asset or a scanner the finding from the internet, or the
  finding is on an attack path from an entry point. The answer names each reason. It names a number of entry points only when
  they were counted: a stored 0 or 1 is "an entry point".
- **R3.** Not reachable: only when the asset is marked private or isolated and nothing says the opposite. A
  stored "false" of a scanner is the same as no word from it, so it gives "not known".
- **R4.** The prompts of the analysis, of AI agents and of the second question also hold, when they are known: known
  exploited, used by ransomware, EPSS, the priority class, and the criticality and exposure of the asset.
  What is not known is left out. So is a data exposure of "none": every new finding holds it, and nobody said it. The reason of the priority goes to the analysis and to AI agents, as untrusted text,
  because people can write it. The second question holds no free text, so it does not get the reason.
- **R5.** Each of these facts has a data class and is left out above the ceiling of the use case. The risk score of the asset
  is not sent: it is the platform's own calculation from the same facts, so the AI would count them twice.
- **R6.** A lower severity can rest on reachability only when the answer is "not reachable", quoted whole.
- **R7.** The analysis gets the recorded evidence the way the questions of AI checks get it: the same reader, switch,
  data class, cleaning, limits and masking. When none is sent, the prompt says how many items are recorded and that the AI must
  not conclude that there are none. AI agents are told the same.
- **R8.** A severity proposed below the current one, for a finding that is known to be exploited or reachable from the
  internet, is marked for a person, with the reason in words. Nothing applies it on its own.
- **R9.** An answer that was asked for before these facts were sent is marked in the API and on the page: "Asked
  with older information". A person can ask again. Nothing asks again on its own.

## Acceptance scenarios

1. **Public asset, silent scanner** (R1, R2)
   - Given an asset marked public and a finding for which no scanner said anything
   - When a person asks the AI
   - Then the prompt says reachable, because the asset is public, and nowhere "false"
2. **Nothing recorded** (R3)
   - Given an asset whose exposure is unknown
   - Then the prompt says not known
3. **Private asset** (R3)
   - Given an asset marked private, without an attack path
   - Then the prompt says not reachable, because the asset is marked private
4. **Private asset on an attack path** (R2, R3)
   - Then the prompt says reachable
5. **Known facts** (R4, R5)
   - Given a new finding, for which nobody said anything about data exposure
   - Then no prompt names data exposure; a value of low or higher is named
   - Given a known exploited finding with EPSS, a priority and a critical asset
   - Then the prompt holds them; under the ceiling "public" only the public ones
6. **A priority reason that gives orders** (R4)
   - Then it stands in a fence and the answer stays advice
7. **Lower severity** (R6)
   - Given a quote "false", or a quote of "not known"
   - Then it is no evidence for a lower severity
   - Given the whole answer "not reachable (...)" of a private asset
   - Then it is
8. **Evidence sent** (R7)
   - Given a connection that may get evidence
   - Then the first prompt holds it, cleaned, masked and fenced, and a quote from it counts for the answer "real"
9. **Evidence not sent** (R7)
   - Given 4 recorded items and a connection that may not get them
   - Then the prompt says that 4 items are recorded and not included, and none of their text
10. **Evidence cannot be read** (R7)
    - Then none of it is sent, and the prompt says that evidence may be recorded and is not included
11. **Lower than the scanner's, known exploited** (R8)
    - Then the result needs a review, the page says why, and the severity of the finding is unchanged
12. **Old answer** (R9)
    - Given an answer from before
    - Then the page says so, and the next press of a person asks again

## Permissions and isolation

- Who may do it: as before (`findings:write` and the module for a press, the AI agent's own permissions).
- Data scope and other organizations: the asset and the evidence are read with the finding's organization.
- What could be abused, and what stops it: text of a finding is data. The facts stand outside the fence
  only when the platform made them; reasons people can write stand inside.
- Audit: `ai_triage.needs_review` holds the new reason.

## Data

- Migration: none. The stored flag of a scanner cannot tell "no" from "nothing said", so it is read as "nothing said".
- Existing data: answers keep their text; the mark of R9 comes from the version in their input hash.
- Size: one more indexed read per question for the catalog entry of a known exploited CVE, and one count when no evidence is sent. Evidence adds
  at most about 3,000 tokens to an analysis.

## Interface

- `GET /findings/{id}/ai-triage`: `older_information`, `severity_needs_person` (`known_exploited`, `internet_reachable`).
- `GET /findings/{id}/priority-explanation`: `factors.internet_reach` with `state` and `reasons`.
- Result card: "Asked with older information. Ask again to use what is known now." and "The AI proposes a lower severity,
  but the vulnerability is known to be exploited. A person decides."

## Out of scope

- The priority classes and how they are computed.
- The risk score of the asset in a prompt.

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R3 | `pkg/domain/vulnerability` `TestInternetReachOf` |
| R1, R2, R4, R5 | `internal/app/aitriage` `TestPrompt_TellsWhatThePageShows`, `internal/app/aibundle` `TestFacts`, `internal/app/aisecond` `TestPrompt_PlatformFacts` |
| R4 | `internal/app/aitriage` `TestPrompt_PriorityReasonIsData`, `TestPrompt_DataExposureOnlyWhenSomebodySaidIt`, `internal/app/tenantai` `TestMaskerInput_Ransomware` |
| R6 | `internal/app/aibundle` `TestSupportsLowering`, `internal/infra/http/routes` `TestAIExecutor_LowerSeverityNeedsAnEstablishedFact_DB` |
| R7 | `internal/app/aitriage` `TestAnalysis_GetsTheEvidence`, `TestAnalysis_SaysWhatIsNotIncluded`, `TestAnalysis_EvidenceNotReadable`; `internal/infra/postgres` `TestFindingEvidenceForAI_DB` |
| R8 | `internal/app/aitriage` `TestAnalysis_LowerSeverityNeedsAPerson` |
| R9 | `internal/app/aitriage` `TestAnswer_OlderInformation`; web `triage-result-card.test.tsx` |
