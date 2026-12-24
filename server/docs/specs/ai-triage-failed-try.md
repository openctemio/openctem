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

## Scenarios

1. **Earlier answer, newer failure** (R1, R2). The answer and its time are shown, and above them the line with the reason.
2. **Only a failure** (R2, R3). The line stands alone.
3. **A newer run waits** (R1). The answer stays and no line is shown.
4. **Unknown code** (R4). The general reason is shown, not the code.
5. **Try again** (R5). The request says `again`, from the line and from the header.
6. **Reader** (R5). Who may read but not ask sees the line without the button.
7. **Taken back, joined** (R6). No line; an earlier answer stays.
8. **Another organization** gets neither the answer nor the failure.

## Interface

`GET /api/v1/findings/{id}/ai-triage` answers the newest run as before. When that
one is not completed, `last_answer` holds the last completed one in the same
shape, if there is one. No migration, no new permission.
