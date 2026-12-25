# A failed AI triage on the finding page

Status: agreed

## Goal

A person who asks for AI triage again and gets no answer still sees the last
good one, reads why the newer try failed, and can try again there.

## Rules

- **R1.** The last completed answer of a finding stays on the Overview tab, with
  its time, and on the AI card of triage mode, while a newer run waits, runs or has failed.
- **R2.** When the newest run failed, one line above the answer says so, with its
  time and the reason. Without an earlier answer the line stands alone.
- **R3.** The line and the button in the header name AI triage as what failed.
- **R4.** The reason is the translated text of the failure code. Text of the AI
  provider is never shown. An unknown code reads as "Something went wrong".
- **R5.** "Try again" is next to the reason for whoever may ask. It always asks the
  model: that nothing changed since the last answer is no reason not to.
- **R6.** A run that was taken back, or that another run answers, did not fail:
  no line.
- **R7.** Both places use the same rule and the same line.
- **R8.** An analysis without one of the five severities, without the reason for it or without
  a summary is no answer. Nothing is filled in, and the reason of the failure says so.
- **R9.** An answer that is incomplete or cannot be read is asked for once more, unless AI was turned off, the data
  policy changed or nobody who asked has the rights any more. Both questions cost tokens. The second bad one is the end.
- **R10.** An incomplete answer that was stored earlier stays as it is and is shown. It is never taken for
  the answer to a new request.
- **R11.** When at least 10 of the last 20 answers of a model in the organization, this one included, were incomplete,
  empty or could not be read, the reason names the model and says that another one is needed. Runs without an answer
  (no place, away, no budget) do not count, nor do answers older than 30 days or of another model. A check of
  many findings stands still by the same rule and says the same.

## Scenarios

1. **Earlier answer, newer failure** (R1, R2). The answer and its time are shown, and above them the line with the reason.
2. **Only a failure** (R2, R3). The line stands alone.
3. **A newer run waits** (R1). The answer stays and no line is shown.
4. **Unknown code** (R4). The general reason is shown, not the code.
5. **Try again** (R5). The request says `again`, from the line and from the header.
6. **Reader** (R5). Who may read but not ask sees the line without the button.
7. **Taken back, joined** (R6). No line; an earlier answer stays.
8. **Incomplete twice** (R8, R9). No summary, twice: failed with "incomplete", no severity stored, two questions paid.
9. **Good at the second try** (R9). The good answer is stored, with the tokens of both.
10. **Turned off in between** (R9). No second question.
11. **An old one without a summary** (R10). A new press asks the model.
12. **Unfit model** (R11). The tenth bad one of 20 says that another model is needed, the ninth does not; with another
    model the count begins anew.
13. **Another organization** gets neither the answer nor the failure, and its answers do not count (R11).

## Interface

`GET /api/v1/findings/{id}/ai-triage` answers the newest run as before. When that
one is not completed, `last_answer` holds the last completed one in the same
shape, if there is one. No migration, no new permission.
