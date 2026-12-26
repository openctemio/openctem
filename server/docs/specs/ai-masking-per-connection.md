# Masking is a setting of each model connection

- Status: Agreed
- Design: [ai-context-masking.md](../architecture/ai-context-masking.md)

## Problem

One masking policy covers every AI model an organization uses. A model that
runs inside the organization gets placeholders instead of the real host names
and addresses, although nothing leaves. Turning classes off for it would also
turn them off for any provider chosen later. Solved when an administrator can
let one connection have the real data, and every other connection keeps masking.

## Requirements

- **R1.** A connection is where the organization's AI requests go: the
  platform's model, the organization's own provider, or its AI workers. Each is
  masked unless its own setting says otherwise. A new connection is masked.
- **R2.** Until someone changes the setting, every organization sends exactly
  what it sends today, the classes it turned off included.
- **R3.** "Send real data" can be turned on only for the organization's own
  provider when it is an OpenAI-compatible address the organization entered.
  The platform's model, the named hosted providers and AI workers cannot have
  it. An address is no proof of where a model runs, so the person confirms that
  the model runs under the organization's control and passes nothing on.
- **R4.** Only an owner or administrator with `settings:write` turns it on,
  after a step-up that no organization policy turns off (critical tier, like
  revealing a stored secret). The confirmation says in one sentence what
  leaves and to which address, and the request names that address: when the saved
  one differs by then, it is refused. The request also sends the version of the
  settings that was shown. It changes with every change of them, also of the
  sign-in, the extra headers or the authority. Another version, or none, is refused with
  "The connection has changed. Look at it again."
- **R5.** With it on, names, addresses, e-mail addresses and code without its
  credentials go out as they are, within the data class and TLP limits, which do not change.
- **R6.** Secrets (keys, passwords, tokens, cookies, session ids) stay masked
  with "Send real data" on. "Send secret values too" is a second choice, off by
  default, offered only while the first is on, with its own confirmation, step-up
  and audit row. It is about the title, the description and other names of a finding.
  Passwords, keys and tokens in lines of code, in what a scanner recorded and in its
  message or advice go to no model, whatever is chosen: new code is stored without
  them, and no person sees them. The code of a leaked-secret finding is never sent: a
  secret we do not recognise there could not be removed from an answer.
- **R13.** The assistant never sends a secret, whatever is chosen here: its
  answers are stored, reopened and given to the model again. The setting says so
  once the assistant is part of the product.
- **R11.** No secret value that was sent comes back out: not in an answer, a
  comment, a stored analysis, a raw response or a log line. A model that repeats
  one gets it replaced by `[REDACTED]`, also when it writes the value another way:
  - in capitals or small letters, in quotes, or 6 characters or more of it;
  - as codes (`%41`, `\u0041`, `&#65;`), in base64 or in hex;
  - over two lines, with spaces or marks between the letters, or as a sum of texts;
  - with its middle or its end left out ("Sup3...77x").

  A value shorter than 6 characters is replaced as a word of its own, one shorter
  than 4 only where it is named ("sid=1"). An ordinary word that is a part of a
  value stays, and so do weakness ids, dates and addresses: a gap in their place
  would tell more than the word does. A value with its gaps in other places is found
  from 6 letters and digits, or from 4 when they are mixed ("48c1"); a value of
  letters only from 8, unless they are words anyone writes ("the username"). An answer is searched whole or not used: one
  longer than 256 KB, one whose search fails and one whose time ends during the
  search give no conclusion. Nothing of them is kept or logged, the reason is, and
  the finding stays as it is. The masking preview never shows one. A log
  line of a masked organization shows placeholders, never the values behind them;
  with real data on, no text of an answer is logged.
- **R12.** Text shaped like one of our placeholders is escaped in every setting,
  so imported text cannot pass for one.
- **R7.** The permission belongs to one provider, address and model. Changing the
  source, the provider, the address or the model ends both choices, and changing back does not bring
  it back ([ai-api-standards.md](ai-api-standards.md), R13 and R17). Changing the key does not end it.
- **R8.** Turning either off takes one click and no step-up; turning real
  data off also turns secret values off. It holds for the next call to the
  model, also inside an answer that is being written: such an answer ends.
  A choice that was turned off stays off, whatever another administrator was
  saving at that moment.
- **R9.** On and off are audited with the address and the person, turning it on
  as critical, and owners and administrators are told. When a change of address
  ended it, the audit row of that change says so.
- **R10.** Triage, AI agents, the masking preview, the assistant and Explain ask
  one shared service, and pass it the connection they are about to use. An
  unknown connection, or a setting that cannot be read, never sends real data.

## Acceptance scenarios

1. **Nothing changed** (R1, R2). Given an organization that never used the
   setting, when triage or an AI agent runs, then the prompt is masked as before.
2. **Turned on** (R3 to R5, R9). Given its own OpenAI-compatible provider, when
   an administrator confirms, then the next prompt holds the real host name and
   a critical audit row names the address.
3. **Secret** (R6). Given only real data is on and text holding a password, a
   private key, a password in an address and a token in a query, then the prompt
   holds a `SECRET` placeholder for each and none of the values.
4. **Platform's model** (R3). When it is asked for while the source is the
   platform, then it is refused; and a stored permission has no effect there.
5. **Hosted provider** (R3). The same for a named hosted provider.
6. **AI worker** (R3, R10). Given the setting is on, when an AI agent runs on a
   worker, then its job is masked.
7. **Address changed** (R7). When the address changes, then the next prompt is
   masked, and stays masked after the old address is entered again.
8. **Changed while a request runs** (R10). Given a request that was built for
   one address, when the setting is turned on for another, then it stays masked.
9. **Stale confirmation** (R4). When the address was changed after the dialog
   opened, then 409 and nothing changes.
10. **No step-up, no permission** (R4). Then 403 and nothing changes.
11. **Another organization** (R1). Its setting has no effect here.
12. **Policy saved later** (R7). When the masked classes are edited while the
    setting is on, then it stays on.
13. **Turned off** (R8, R9). Then the next prompt is masked again.
14. **Unreadable** (R10). When the setting cannot be read, nothing is sent.
15. **Secret values too** (R6). When it is asked for while real data is off, then
    it is refused. When it is on, the prompt holds the password.
16. **The model repeats a secret** (R11). Given secret values are sent, when the
    answer holds the password alone, in a sentence or in a quote, then the
    comment, the stored result and its raw response hold `[REDACTED]`. When the
    answer is not readable, the log line holds no secret either.
17. **Forged placeholder** (R12). Given real data is on and text holding
    `SECRET_1`, then the model sees another placeholder in its place.
18. **Turned off during an answer** (R8). Given an assistant answer that makes a
    second call to the model, when real data is turned off after the first, then
    the second call is not made and the answer ends.
19. **Turned off while another saves** (R8). Given real data is on, when one
    administrator turns it off while another turns secret values on, then the
    second gets 409 and both stay off.
20. **Changed while another confirms** (R4, R7). When the sign-in, the extra
    headers, the authority or the model changes between the check of a
    confirmation and its write, then it gets 409 and nothing is stored, for real
    data and for secret values.
21. **Changed after the page was shown** (R4, R7). When any of these changes and a person then
    confirms on a page from before, then it gets 409, the page reads the
    settings again and nothing is stored. The same without a version.

## Permissions and isolation

- Read: owner or administrator with `settings:read`. Change: with
  `settings:write`; turning on also needs step-up.
- Every read and write is by the organization of the session.
- What could be abused: someone turns it on, then points the address to a
  server of their own. R7 ends the permission at that moment; R9 tells the others.

## Data

- Migration: none. The permission is stored in the organization's masking
  document (`tenant_ai_settings.masking`) under `connections`, by connection
  name: today only `own`, with the provider, the address, whether secret values
  may go too, the person and the time. Several connections later means several names in the same place, each
  with its own permission; a name that is not there is masked.
- Existing data: unchanged. An older version ignores the entry and masks.

## Interface

- `GET /api/v1/organization/settings/ai/masking` also returns the connection in
  use, whether it can have real data and whether it does.
- `POST` and `DELETE /api/v1/organization/settings/ai/masking/real-data`, and the
  same under `/real-data/secrets`. `POST` names the provider and address shown
  and sends `version`, from `connection.version` of the `GET`. A request without it gets
  409 (`AI_CONNECTION_CHANGED`).
- Settings > AI > Data masking: switch "Send real data to this model", shown
  only where R3 allows it. Confirmation: "Real host names, addresses, people and
  code from findings go to {address}." with the box "This model runs under our
  control and passes nothing on". Then the switch "Secret values too": "Passwords,
  keys and tokens in the title or description of a finding go to {address}. Those in lines
  of code or in what a scanner recorded go to no model."

## Out of scope

- Several connections per organization, and a choice per kind of data.
- A learning set. The platform's model marked as internal by the platform
  administrator: a slice of its own after this one. Real data for AI workers: the platform does not know which
  model a worker uses.
- Own providers on a private address: the platform refuses those today.
- A value the model describes or encrypts ("the word for a dog, then two sevens"),
  writes backwards, with look-alike letters, in base32 or compressed, or in parts of
  fewer than 6 characters each. The confirmation of R6 is the control.

## Open questions

| Question | Answer |
|---|---|
| | |

## Tests

| Requirement | Test |
|---|---|
| R1, R3, R7, R10 | `pkg/domain/tenant`: `TestAIMaskingPolicy_RealDataPerConnection`, `TestAISettings_Connection` |
| R2, R4, R5, R8 | `internal/app/tenantai`: `TestRealData_TwoChoicesForTheOwnConnection`, `TestRealData_Refusals` |
| R5, R6, R11, R12 | `pkg/aimask`: `TestReal_*` |
| R4, R7, R8, R9 | `internal/infra/http/routes`: `TestAIRealDataRoutes_DB`, `TestStepUpRoutes*` |
| R13 | `TestReal_SecretsMaskedWhateverIsAllowed`; the assistant's own test comes with it |
| R10 | `TestAITriage_MasksForTheConnectionInUse`, `TestAIExecutor_RealDataForTheOwnModel_DB`, `TestAIWorker_JobIsMaskedWhateverTheOwnModelMayHave_DB`, `TestRealData_BoundToTheConnectionInHand` |
| R11 | `TestAITriage_RepeatedSecretIsRemoved`, `TestAIExecutor_RealDataForTheOwnModel_DB`, `TestUnmask_*`, `TestRead_KeepsNoValueThatWasSent`, `TestUnmaskTriageOutput_NoSentValueInANumberOrAName`, `TestAIAnswer_NothingIsKeptOfOneThatWasNotRead_DB`, `TestQueueWorker_TheTimeEndsWhileAnAnswerIsRead`, `TestApply_NothingOfAnUnreadAnswer` |
| R8, scenario 19 | `TestAIRealData_TurningOffWins_DB` |
| R11, log line | `TestAITriage_UnreadableAnswerIsLoggedMasked`, `TestAITriage_UnreadableRealAnswerIsNotLogged` |
| R8, scenario 18 | with the assistant, whichever of the two lands second |
