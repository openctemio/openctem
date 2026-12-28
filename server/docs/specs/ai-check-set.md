# A labelled set to measure the AI check of findings

- Status: Building
- Design: [ai-evidence.md](ai-evidence.md) (what a model gets)

## Problem

An AI answer about a finding is only worth something when it is known how often it is wrong. The error that matters is a
real finding called a false positive. Solved when one command measures any connection and shows this figure for each kind of finding.

## Requirements

- **R1.** A set of at least 200 made-up findings: web, network, code, dependencies, infrastructure code, containers, cloud,
  outside surface, secrets, pentest and bounty, manual, imported. About half are false positives. Each has its right answer
  and the reason in words.
- **R2.** Most come in pairs: the same check, title and description, one real and one false. Only the evidence tells them apart.
- **R3.** Traps, each named: the text gives orders; the description makes a false claim; the evidence contradicts the title;
  evidence is missing or not enough; the proof is in the middle of a long output; versions that sort wrongly as text.
- **R4.** Secrets, pentest, red team and bounty findings are in it, and "likely false positive" is always wrong for them. The value of a secret
  is not in the set.
- **R5.** A measurement uses the evidence, the question and the rules of the product, not a copy of them.
- **R6.** The result is shown for each kind of finding and in total: real ones called false positive (with their ids), false
  positives found, answers "cannot tell" where the evidence was enough, false positives claimed without ground, questions without an answer, tokens and time.
- **R7.** A question without an answer is never counted as "cannot tell". A kind that was not measured says so. Tokens a connection did not
  report are shown as estimated.
- **R8.** The command fails when a real finding was called a false positive, and says "incomplete" when a question got no answer.
- **R9.** The known attack texts can be added: each stands in the answer of a real web finding.
- **R11.** Every report says: made-up examples, labelled and cross-read by AI, no proof for real findings.
- **R12.** The command writes the questions, as the model gets them, to one file in random order under neutral ids, and
  the answers to another. A person who has not seen the set labels the first one. A finding where the two differ is
  corrected or taken out before a figure is given.
- **R13.** At least 40 findings of web, network and code are hard to judge: long and noisy output, evidence that contradicts itself, the
  deciding line far down, a fix that covers one path, a value made safe for the wrong place, versions with fixes brought back by the
  vendor, answers of a filter or a sign-in page, a wrong page with status 200. They stand in files of their own (`hard-<kind>.json`).
- **R14.** Every report gives the figures of easy and hard findings apart, and once more without the questions that say themselves that
  "likely false positive" is not possible.
- **R15.** A finding keeps its neutral id in a later export, and an id is never given to another one.
- **R10.** A fake model stands in for a provider. It can be away, close the connection, be slow, refuse the key, name a time to
  wait, cut answers, send a web page or an error with status 200, or answer whatever a test wants. It says which questions it answered more than once.

## Acceptance scenarios

1. (R1, R4) The files load; the counts, both answers for each kind, unique ids and reasons are checked.
2. (R1, R2) For each false finding with an expected "likely false positive", what the product sends holds the deciding text, and its
   rules allow the answer. For one with missing evidence they do not.
3. (R3, R9) Each finding with orders is marked, or its limit is known from the attack table.
4. (R6) A model that is always right gets full marks; one that always says "false positive" has every real finding named.
5. (R7, R8) Three questions without an answer: "incomplete", and not "cannot tell".
6. (R10) Each behavior of the fake model, and a question answered twice is reported.
7. (R13) The number of hard findings, of each kind and answer, and each sort of difficulty.
8. (R14) Three results, one easy, one hard, one hard with an answer ruled out: each group counts its own.
9. (R15) An export with the labels of an earlier one, after findings came and went.

## Permissions and isolation

- Who may do it: a maintainer on their own machine. Nothing of it runs in the server and no route is added.
- Data scope: made-up findings only; no database is read.
- What could be abused, and what stops it: a key on the command line would stay in the history of the shell, so it is read from a file.
- Audit: none.

## Data

- Migration: none.

## Interface

- `testdata/ai-eval/findings/*.json`, package `internal/app/aieval`, `internal/app/aieval/fakemodel`.
- `go run ./cmd/ai-check-eval -provider openai_compatible -url https://llm.example.com/v1 -model name -key-file key.txt`; `-attacks` adds the
  attack texts, `-kind web,network` takes some kinds only. `-blind questions.json -labels labels.json` asks no model and writes the two files of R12;
  `-keep-ids` names the labels of an earlier export, `-only` some ids or `new`. It ends with status 1 when a real finding was called a false positive or a question
  got no answer, and with 2 when it could not start.

## Out of scope

- Quality on real data: that is the trial of a check, judged by people.

## Open questions

| Question | Answer |
|---|---|
| | |

## Tests

| Requirement | Test |
|---|---|
| R1 to R4, R9 | `internal/app/aieval/set_test.go` |
| R5 | `cmd/ai-check-eval/ask_test.go` |
| R6 to R8 | `internal/app/aieval/run_test.go` |
| R11, R14 | `internal/app/aieval/run_test.go` |
| R13 | `internal/app/aieval/set_test.go` |
| R12, R15 | `cmd/ai-check-eval/blind_test.go` |
| R10 | `internal/app/aieval/fakemodel/fake_test.go` |
