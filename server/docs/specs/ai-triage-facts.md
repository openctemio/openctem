# The AI gets the data flow of a code finding

- Status: Building
- Design: [ai-triage.md](../architecture/ai-triage.md)
- Builds on: [ai-check-findings.md](ai-check-findings.md), [ai-reachability-facts.md](ai-reachability-facts.md)
- Also read by connected applications: the stored code of a finding leaves through
  [the details of a finding](mcp-finding-details.md) under its switch, consent and rights.

## Problem

A scanner reports a line such as `db.query("... " + name)`, and a few lines above stands `name = sanitizeInput(...)`.
Whether the finding is real is decided in the body of `sanitizeInput`, in another file. The scanner followed the value through
that function and the platform stores its steps with their code, but the AI does not get them. It then rightly says Cannot tell.
Solved when the stored steps are part of the question.

## Requirements

- **R1.** A fixed rule chooses what is sent. No model chooses and no tool is called. The same stored data gives the same text.
- **R2.** The question of a check and the analysis of one finding hold the same steps: number, role, file, line, function and what
  the scanner says, and the code around each step.
- **R3.** Only a data flow of the commit the finding was last seen in is sent. When one of the two is not known it is sent, and the
  question says so. One of another commit is not sent, and the question says that it is there.
- **R4.** A data flow that is reported again without a change gets the commit of the new report. A report without a commit
  changes nothing.
- **R5.** Steps and code together, with their labels, take about 4,500 bytes at most. Of the steps the end, the beginning and those that clean the value come
  first, then the rest from the end. Each step gives its own lines first, then what surrounds them; the own lines of many steps
  never take the room of what surrounds the first ones. What is left out is said, and
  the field is named as sent in part.
- **R6.** The code is evidence. What the scanner says about a step is not. The lines do not count for the 5 that "likely
  false positive" needs around the reported place. When there are several data flows and a step, or the code of one, is left
  out or was reported without code, and its line is not in the question otherwise, the answer cannot be "likely false
  positive", also not with a quote from the lines of the finding: on what is not shown the value can arrive uncleaned.
- **R7.** The field is `finding.data_flow`, class restricted. When the class does not allow it, nothing of it is sent, also not that
  there is one, and it is named as withheld.
- **R8.** It is masked as code is: known secrets first, over the whole stored text, then the names of the organization. A
  finding about a leaked secret sends no data flow and none is read for it.
- **R9.** The data flow is part of the input. When it changes the old answer no longer holds, and findings are answered together
  only when their data flows are equal.
- **R10.** When it cannot be read the question ends as failed and is asked again. It is never left out silently: "there is
  none" and "could not look" are not the same.

## Acceptance scenarios

1. **Password in a step** (R8). In the code, the message or the reported part of a step: not in the question, with every masking
   setting of the connection. When two texts hold the line and only one shows that it is a secret, it is masked.
2. **Data class internal** (R7). No step and no word about one. The field is withheld.
3. **Another commit** (R3). Not sent, and said. Shortened commits are compared by their beginning.
4. **Orders in a step** (R2). In the message, the function, the path or the code: Cannot tell.
5. **Not readable** (R10). The database fails: no question is sent, and the run is tried again.
6. **Function elsewhere** (R2, R6). The body is in the question, and a quote from it can carry the answer. A quote from
   the list of the steps cannot carry "likely false positive".
7. **Fifteen findings whose deciding function is elsewhere** (R2). For each the body is in the question.
8. **100 steps** (R5). Beginning, end and the cleaning step are there, the size holds, the cut is said.
9. **Two data flows** (R6). Both shown: the cleaned one can carry an answer. The second only in part: it cannot, but Real is possible.
10. **Changed data flow** (R9). Another input and another group. (database)
11. **Same data flow in the next commit** (R4). The row stays and names the new commit. A report of another organization
    does not move it. (database)
12. **Another organization** (R2). The finding is not there. (database)

## Permissions and isolation

- Who may do it: who may ask the AI today. The steps belong to the finding, so nobody reads more than before.
- Data scope: the same as the finding's page.
- Another organization: the steps are read through the finding, with the organization in each query.
- What could be abused, and what stops it: the author of the scanned code writes orders into it or into a function's name. Every
  text is cleaned, stands in a fence, and orders make the answer Cannot tell. An old step that shows a cleaned function which has
  changed since: R3. A harmless way shown and a harmful one left out: R6.
- Audit: unchanged.

## Data

- Migration: none.
- Existing data: a data flow stored for an earlier commit is not sent until the next scan reports it. Answers are kept.
- Size: at most about 1,500 tokens more for a finding that has a data flow, nothing for the others. Two indexed reads for such a
  finding, none for the others. A scan of a new commit updates one row for each data flow that has not changed, in one
  statement.

## Interface

- Under the answer the field is called "the steps of the data flow". No new setting.

## Out of scope

- Other facts of the platform: packages of the asset, controls, decisions on the same check elsewhere.
- Tools for the model.

## Tests

| Requirement | Test |
|---|---|
| R1, R2, R3, R5, R6, R7, R8 | `internal/app/aiquestion` `TestFlow_*` |
| R2, R7, R8, R9, R10 | `internal/app/aitriage` `TestDataFlow_*` |
| R4 | `tests/integration` `TestFindingDataFlows_ReplacedOnlyWhenChanged` |
| R8 | `internal/app/tenantai` `TestBundleInput_NamesInTheDataFlow` |
| R2, R3, R9 | `internal/server` `TestAIQuestion_HoldsTheStoredDataFlow_DB` |
