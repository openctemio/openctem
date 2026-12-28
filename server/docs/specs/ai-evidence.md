# What a scanner recorded can go to an AI model

- Status: Building
- Design: [ai-context-masking.md](../architecture/ai-context-masking.md),
  [finding-evidence.md](../architecture/finding-evidence.md), [ai-triage.md](../architecture/ai-triage.md)

## Problem

Whether a finding is a false positive is seen in what the scanner recorded: the request and the
answer, the output of the tool, the installed version. A model that gets only title and description
gives an opinion. Such records also hold cookies, passwords and text written by the scanned site.
Solved when an organization can let a model read them, and no login data goes with them.

## Requirements

- **R1.** One switch per connection, off until an administrator turns it on. Off: nothing of
  R3 leaves. It is read for each question, so turning it off counts from the next one. The switch is in the AI
  settings under Data masking. It names where the data goes, and asks before it is turned on.
- **R2.** The switch counts for the provider, address, model, sign-in, extra headers and certificate authority, or the
  mark of the platform's model, for which it was turned on. When one of them changes, it is off, and changing back does not turn it on.
  Who saves the change is told. Another key alone changes nothing. The masked classes and the
  permission for real data are separate settings; saving them does not change it.
- **R3.** What goes, by what is stored, for every source: request and answer; output of the tool with the
  expected and the actual value; package, installed version, fixed versions and affected range. The data class of the
  work must allow it too: request, answer and output are restricted, the package is internal. The rules of a pentest
  campaign come first.
- **R4.** Before masking, login data is taken out: the values of headers that hold a login, key or token; such
  parameters in an address, a form, JSON, XML or a page; the whole body of a sign-in and of its answer; keys and tokens
  known by their form; long random codes (32 characters or more, with small and capital letters and digits). A code
  of digits and small letters only, or of capitals only, stays when nothing names it: a checksum looks the same and is
  often the evidence. A value taken out in one place is taken out of every recorded text of the finding, also where it
  stands without its name: headers, both bodies, what the tool extracted, its output. This is for values of 4 characters or
  more that are no switch. After a sign-in, or when the matched text or the body was removed, the extracted values are left out with the
  reason, and so are the bare values a tool lists. In its place stands `[removed: login data]`, `[removed: secret value]` or
  `[removed: long code]`. What stands around a value stays: the scheme of a sign-in, the flags of a cookie, names of
  parameters, algorithms and dates. For a signed token the mark names a known algorithm, which standard claims there are,
  whether it is signed, and whether it was valid or expired when it was recorded, has no expiry or cannot be read;
  never a value of it.
  This holds for every model, also with real data and secret values turned on.
- **R5.** What cannot be cleaned with certainty is left out: a broken or cut head, JSON that does not parse,
  binary, packed or encoded content, a content type the platform does not know.
- **R6.** Then names and addresses are masked as restricted data.
- **R7.** Each part has a size. The part around the place the check matched is kept, a cut is marked in the text and
  in the result. The request line is never cut: when it is too long, the request is left out. A cut never leaves half
  a word. Where the platform cut a text when it stored it, the word beside that place is taken out as well: it can be
  a part of a token, which R4 would not know by its form.
  When a text was cut and it is not known which place the check matched, the part counts as not whole (R9), the reason
  is "cut", and the model is told that it does not see everything. A CVE number in the output is no matched place.
- **R8.** What was left out is named by field and kind of reason, never by value.
- **R9.** "Likely false positive" is possible only when everything that this kind of finding needs was sent, the
  matched text was not removed, and no text gives orders. Never for a secret, a pentest, a red team or a
  bug bounty finding.
  A recorded request for another page than the finding is about counts as not sent, and the text says so. The page is the address
  of the finding, or without one the paths its title names.
- **R10.** Separately stored secret values are never read. A secret finding sends nothing of R3.
- **R11.** Equal findings can be recognised by a hash made of the whole cleaned text, with the asset's own names replaced.
  There is none when something was left out or the text gives orders.
- **R12.** The same stored data gives the same text.

## Acceptance scenarios

1. **Off** (R1). Given a stored request and answer, when a question is built, then nothing of them is in it, and
   the reason is "off".
2. **On** (R1, R3). Then request, answer and output are in it, and the preview shows the same.
3. **Class** (R3). Given the switch is on and the class is internal, then only the package goes.
4. **Login data** (R4). Given cookies, tokens in address, form, JSON and page, and basic sign-in in a curl command, then none of
   the values is in it, also when real data and secret values are on.
5. **Sign-in** (R4, R9). Given a request that posts a password, then both bodies are gone and "false positive" is not possible.
6. **Cannot be cleaned** (R5, R8). Given a cut head, JSON without its end, binary or encoded content, then the part
   is missing with the reason "unsafe".
7. **Long** (R7). Given 60,000 characters with the match in the middle, then the match is there, the size is kept and the
   cut is marked.
8. **Matched text removed** (R9). Then "false positive" is not possible.
9. **Orders in a page** (R9, R11). Then the text is marked, "false positive" is not possible and there is no hash.
10. **Equal** (R11). The same answer from two hosts gives one hash; another status line gives another.
11. **Address changed** (R2). Then the switch is off, and stays off after the old address is entered again. The same for
    another model or another sign-in.
12. **Turned on for a connection that changed meanwhile** (R2). The version shown is not the saved one: 409, nothing changes.
    The same without a version.
13. **Another organization** (R1). Its switch and its records have no effect here.
14. **Each source** (R3, R9). Web, network, code, dependency, infrastructure code, container, secret, pentest, bounty,
    manual and imported: what is sent and whether "false positive" is possible is as in the table below.

15. **A value without its name** (R4). Given a password that a page holds in a field "db_password", then it is in no other
    part: not extracted, not in `["..."]` of the tool, not in a header. The same for a code of small letters and digits.
    A cookie is taken out of its whole record when it is stored.
16. **Cut, and no place known** (R7, R9). Given a page of 28,000 characters and no matched place, then "false positive" is not
    possible, the reason is "cut", and equal pages still have one hash. With the matched place in it, it is possible.

## What each source needs for "likely false positive"

| Source | Needs |
|---|---|
| Web (dast) | request and answer |
| Outside surface (easm) | request and answer, or output |
| Network and hosts (va) | output, or installed version with the affected range |
| Code (sast, sarif) | the lines of code |
| Infrastructure code (iac) | the lines of code, or output |
| Cloud (cspm) | output |
| Dependencies, containers | installed version with a fixed version or an affected range; for a wrong setting, as infrastructure code |
| Secret, pentest, red team, bug bounty | never |
| Every other | any one of these, whole |

## Permissions and isolation

- Who may do it: owners and administrators with `settings:write`; turning on also needs step-up, whatever the policy of the
  organization. Turning off is one click.
- Data scope: the caller has already checked that the person may open the finding.
- Another organization: every read is by organization and finding.
- What could be abused, and what stops it:

  | Threat | Control |
  |---|---|
  | A cookie or token of the scanned system reaches a provider | Taken out by name, by place and by form; what is not certain is left out; masking after that |
  | A scanned page gives the model orders | One cleaner, a block with a random name, a mark that makes "false positive" impossible |
  | An attacker hides the text that proves the issue behind a long page | The text around the match is kept, a cut is marked |
  | Somebody turns it on and then changes the address | R2 |
  | A tool repeats a login value without its name | Every value taken out is searched for in all recorded texts; what a tool extracted from a removed text is left out. When the value was taken out of a record as it was stored, and the output of the tool, which is stored apart, repeats it in a sentence, nothing shows that it is one: not solved |
  | A login is written in a way nobody foresaw | Not solved by rules alone; that is why the switch is off by default and says what leaves |

- Audit: `ai_settings.evidence_allowed` (critical), `ai_settings.evidence_stopped`, with the address and the person. Owners and
  administrators are told when it is turned on.

## Data

- Migration: none. Stored under `evidence` in `tenant_ai_settings.masking`, by connection.
- Existing data: unchanged; the switch is off for everybody.
- Size: read for up to 200 findings at once, 20 for each statement, at most 6 records of each.

## Interface

- `POST` and `DELETE /api/v1/organization/settings/ai/masking/evidence`. `POST` names the connection, provider, address,
  mark and version shown (`connection.version` of the `GET`). The masking policy says whether the connection may have it and whether it is on.
- Text of the switch: "Send what the scanner recorded". "Requests and answers, output of the tool, package versions. Passwords,
  cookies and tokens are removed first. Goes to {address}."

## Out of scope

- AI workers: the platform does not know which model a worker uses, so the switch is not offered for them.
- Pictures, attachments, records of a retest.
- The platform's model without a mark: its administrator can change the address without the organization being asked, as for
  everything else sent to it.

## Open questions

| Question | Answer |
|---|---|
| | |

## Tests

| Requirement | Test |
|---|---|
| R3 to R5, R7 to R12 | `internal/app/aievidence`: `clean_test.go` (R7, stored cuts: `TestTextEdits_NoPartOfATokenWhereTheStoredTextWasCut`), `hidden_test.go` (R4, R7: scenarios 15, 16), `evidence_test.go` |
| R1, R2 | `internal/app/tenantai/evidence_test.go`, `internal/infra/http/routes/ai_evidence_route_db_test.go` |
| R3, R10, R12 | `internal/infra/postgres/finding_evidence_for_ai_db_test.go` |
| R6, R9 | `internal/app/aibundle/evidence_test.go` |
