# A leaked secret shows its lines, never its value

- Status: Agreed
- Design: [secret scanning](../architecture/secret-scanning.md)

## Problem

A finding for a private key file shows `----********` as its code. The whole match is masked as one value, so the header
that says what was found is lost, and no line around it is read. A person cannot tell what was found, whether it is real,
or where to fix it without opening the repository. It is solved when the page shows the line with its name, a few lines
around it and the facts the scanner knows, and the secret itself has not left the machine that scanned.

## Requirements

**What is hidden (one function, used by producers and by the platform)**

- **R1. Hide the value, keep its shape.**

  | Found | Shown |
  |---|---|
  | PEM key | the BEGIN and END lines, `[hidden, 24 lines]` between them; key headers (`Proc-Type`, `DEK-Info`) count as hidden |
  | `name = value`, JSON, YAML, `.env`, with or without quotes | the name, separator and quotes; the value is `********` |
  | URL with a password | the scheme, user, host and path; the password is `********` |
  | Header or command with a token | the header name and scheme (`Authorization: Bearer`), or the option (`--token`) |
  | Anything else | as before this spec |

  A known public prefix (`AKIA`, `ghp_`) stays in front of `********`; no other character of a value is shown. BEGIN
  and END lines are kept only for a fixed list of key labels.
- **R2. The function decides line by line and refuses when in doubt.** It hides every secret the scan knows, each line of
  a secret that spans lines, its base64 and its escaped (`\n`) form, and every value in a shape of R1. A line that then
  still holds a word that could be a secret, is over 1 KiB, or is not UTF-8 text becomes `[line hidden]`. Applying it
  twice changes nothing.

  **The bound on the work is a count, not a clock**, so the same text always gives the same result, on a slow machine
  too. A text is read at most 4 times; if it still changes after the last time, every line of it is hidden, not shown.
  The platform reads at most 8 KiB of lines for one finding and 4 MiB of lines for one report. Past that the lines are
  left out, the state is `unreadable`, and the finding is kept.
- **R3. No line of a key body is ever shown**, also when the key has no END, is cut by the window, or was not reported by
  the scanner. Without an END, everything from BEGIN to the end of the file is body.

**Lines around it (CI job and sensor)**

- **R4.** Up to 5 lines above and 5 below come with the finding. The producer reads them only when the scanner gave it
  the raw secret and the file holds that secret at the reported lines. Otherwise it sends the masked match alone.
- **R5. Everything is hidden before it leaves the machine.** The final check of the report also looks for each line of a
  known secret and its base64. In a CI job a hit removes the lines from all secret findings of the report; if it remains,
  nothing is sent, as today.
- **R6. A change from a fork reads no lines.** SARIF, GitLab reports and the job log carry the masked match, never the
  lines around it.
- **R7. It can be switched off where the code is.** `OPENCTEM_CODE_SNIPPETS=false` also covers secrets. The sensor gets
  the same switch, `SENSOR_CODE_SNIPPETS=false`, for all code findings. The platform cannot switch it on again.
- **R8. The producer says what it did**: `around`, `whole_file`, `off`, `not_in_files` (only in the history) or
  `unreadable`. The page never guesses.

**Facts**

- **R9.** Sent only when known, and left out otherwise: the kind of secret, its length ("under 16 characters" for a
  shorter one), the number of lines of a key, whether the key has a passphrase, and whether the value is a placeholder.
  Placeholder means it cannot be a value (`<your-key>`, `${NAME}`, one repeated character) or is a published
  documentation example. A common password such as a default word is not called a placeholder.
- **R10. Facts never decide.** They change no severity, status, gate, deadline or grouping: whoever writes the file or
  uploads the report controls them.
- **R11.** "Also in N other places" counts findings with the same secret that the reader may see. No number is shown when
  the producer sent no keyed hash, and nothing says that hidden ones exist.

**Platform**

- **R12.** On receipt the platform applies R1 to R3 itself to the match, the lines and the sources kept per tool. A marker
  or asterisks exempt nothing but themselves. A well masked snippet is stored unchanged. The other code of a secret
  finding (data flow steps, related locations, stack frames, attachments) gets the same, on receipt and when it is read.
- **R13. The finding stays the same finding.** `secret.masked_value`, the fingerprints and the reported line keep their
  present form. No identity is built from the snippet, the lines or a fact.
- **R14. One scan, one picture.** Match, lines, their first line number, position, commit and the state of R8 are
  replaced together, by the tool that owns the text. A producer without R8 never replaces a picture that has it. `off`
  removes stored lines. This holds for the update of existing findings too, not only for new ones.
- **R15.** The secret is never stored or logged and there is no way to reveal it. AI, tickets, exports and notifications
  leave the match and the lines of a secret finding out. The assistant does too. An application over MCP that may read
  details of findings gets them by the rules of [R36 to R42](mcp-finding-details.md).

**Page**

- **R16.** The finding page shows the code with real line numbers; a hidden block takes the place of its lines. The panel
  keeps its short form without code.
- **R17.** `whole_file` shows "The whole file is a private key". `off`: "Code is switched off for this scan."
  `not_in_files`: "Only in the history, not in the current files." `unreadable`: "The lines could not be read." No state
  (an older scan): "Scan again to see the lines around it." No empty box and no `----********`. Each offers View source
  when the repository address is known.

## Acceptance scenarios

1. **Key file** (R1, R9, R17): a file that is one RSA key of 26 lines. The page shows BEGIN, `[hidden, 24 lines]`, END,
   the kind, "26 lines", the passphrase if known, and "The whole file is a private key".
2. **Password in a config file** (R1, R4): `DB_PASSWORD=...` on line 12. Lines 7 to 17 are shown, line 12 as
   `DB_PASSWORD=********`; a second, unreported password on line 14 is hidden too.
3. **Several secrets on one line** (R1, R2): each value is hidden, every name stays.
4. **Split, encoded or repeated** (R2): a secret over two lines, base64 of a key, a key in a JSON string with `\n`, and
   the secret again in a comment above. No part of 8 characters or more is in the report.
5. **Key without END, and a window that starts inside a key** (R3): only the marker, no body line.
6. **Minified file, long line, binary, CRLF, non-ASCII** (R2, R4): a long or binary line is `[line hidden]` and the lines
   after it keep their numbers; CRLF and non-ASCII text are kept and columns still match.
7. **Moved or removed** (R4, R8): the file no longer holds the secret at that line. No line is read; `not_in_files`.
8. **Fork, and switched off** (R6, R7): no file is opened for lines.
9. **Final check** (R5): a forced miss in the masking drops the lines; the finding is still sent.
10. **Hostile report** (R10, R12): a raw key inside "BEGIN … `[hidden, 24 lines]`", a raw token beside asterisks, a
    payload in the BEGIN label, a false placeholder. The stored text holds none of it and the gate result is unchanged.
11. **Old and new** (R13, R14): an old finding is scanned by a new producer. Same finding id, status, comments and
    history, now with lines. An old producer then reports it again: the lines stay. A new producer with an old platform:
    accepted, same finding, no raw value stored.
12. **Two keys in one file** (R13): still two findings before and after.
13. **Same secret elsewhere** (R11): three findings, the reader's scope holds two: the page says 1 other place. A person
    of another organization gets 404.
14. **Leaving the platform** (R15): the prompt of each AI use, a ticket, each export, a notification and an answer of the assistant
    hold neither the match nor a line.

## Permissions and isolation

- Who: whoever may read the finding, unchanged. No new permission or endpoint.
- Data scope: the count of R11 uses the reader's organization, data scope and viewer rules in the query.
- What could be abused, and what stops it:
  - *A credential beside the reported one leaves the machine.* R2 hides by shape and by look, refuses in doubt, R5 checks,
    R12 repeats. R7 is the way out for repositories where the limits below are not acceptable.
  - *A hostile file* (links, huge files, hidden characters): the reader stays inside the scanned tree, reads regular files
    up to 16 MiB, and the page shows the code as text with hidden characters made visible.
  - *A hostile report:* R10, R12.
  - *Guessing from facts:* no exact length for a short secret, and a default password is not announced (R9).
- **What may stay visible.** A secret the scan reported is never shown. A second secret near it, which no scanner
  reported, may be, in three cases:

  | Limit | Example | Shown in the test set |
  |---|---|---|
  | A random value without a name and without a known start | a bare word on its own line | 1,043 cases, 2.5 % of such values; the test fails above 3 % |
  | A plain word in a sentence | `the pass is sunshine` | 205 cases |
  | A value that reads as a variable | `$summer` | 124 cases |

  Outside these three, none of 951,440 cases was shown (10 rounds, new values each time). The set is made-up examples,
  labelled and cross-read by AI. It is no proof for real findings.
- Audit: none new; nothing about the content is logged. The job log gives counts: shown, hidden lines, not read.

## Data

- Migration: none. The lines use the existing columns. State, facts and the commit of the lines are in the finding's
  metadata under `_secret_facts`, checked again when read. They are not in the typed details: a server one version older
  refuses a document with members it does not know, so after a rollback the masked value would be missing.
- On the wire: the lines use `location.context_snippet`; state and facts are in the finding's `io.openctem` extension, so
  the report version stays 2.0 and an older platform ignores them.
- Existing data: unchanged until the next scan. Nothing is rewritten in bulk.
- Size: a producer sends at most 6 KiB of lines per finding and reads 10,000 locations per report. Only secret findings
  with a match read a file. The platform's own bounds are in R2.

## Interface

Finding page: section "Code location" as for other code findings; section "Secret" gets Length, Lines, Passphrase,
Placeholder and "Also in", each only when known. Under the lines, one sentence: a random value without a name, a plain
word, or something that reads as a variable may stay visible. API: `secret_facts` on the finding, left out when nothing
is known. Settings: `OPENCTEM_CODE_SNIPPETS` (exists, on by default, now covers
secrets) and `SENSOR_CODE_SNIPPETS` (new, on by default). The changelog says first that lines around a secret are now
sent, and how to switch it off.

## Delivery

Any mix of versions is safe (scenario 11), but lines appear only when both sides are new. Order: **ctis** v2.0.6 (function,
reader, importer), then **openctem** (R12 to R17), then **sdk-go**, then **sensor**; **ci** needs only ctis and follows
openctem. R11 comes last, as its own change: producers must first send the keyed hash the platform already accepts, and
that moves the stored key of a finding through the existing adoption step.

## Out of scope

- Reading lines for a scanner that does not give the raw secret, and for uploaded report files.
- Lines from an older commit when the current file no longer holds the secret.
- The same secret across repositories: each repository has its own hashing key, on purpose.
- An organization-wide switch in the console.

## Open questions

| Question | Answer |
|---|---|
| Are lines around secrets on by default? | Yes, as for other code findings, with both switches of R7. The changelog says it first |
| Show the first 4 characters of any long value, as the masked value does today? | No, only public prefixes |
| Is R11 part of the first release? | No, the release after it |

## Tests

| Requirement | Test |
|---|---|
| R1 to R3 | ctis `TestSecretLines_*` (one per row and edge case), `FuzzSecretLines` (no 8-character part of a known secret survives; idempotent) |
| R4 to R8 | ctis `codesnippet` `TestFill_Secret*`; ci `TestScan_SecretLines*`; sensor `importparse` `TestBetterleaks_Lines*` |
| R9, R10 | ctis importer `TestLeaks_Facts`; server `TestSecretFacts_DecideNothing` (only listed files read them, no gate among them) |
| R11 | server integration `TestSecretPlaces_StayInScope` |
| R12 to R14 | server ingest `TestSecretLines_*`, `TestSecretFacts_Stored`; `TestEnrichFrom_SecretPictureIsReplacedAsOne`; integration `TestSecretLines_*`; handler `TestFindingAnswer_OtherCodeOfASecret` |
| R15 | server `TestSecretFinding_CodeNeverLeaves` (only listed files read the code of a finding), and a test at each way out: `TestBuild_SecretFindingNeverSendsSnippet`, `TestTriagePrompt_NoSnippetForASecretFinding`, `TestPrepareResult_NoCodeOfASecretFinding`, `TestDataFlowSection_NotForSecretsOrExposedData` |
| R16, R17 | web `finding-code-location.test.tsx`, one case per state |
