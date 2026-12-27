# AI connections through a gateway, third slice

- Status: Agreed (23 December 2026)
- Design: [ai-triage.md](../architecture/ai-triage.md), [outbound-requests.md](../architecture/outbound-requests.md)
- Builds on: [ai-api-standards.md](ai-api-standards.md), [ai-api-standards-2.md](ai-api-standards-2.md). Their rules
  for addresses, keys, limits and audit hold here too.

## Problem

An organization whose gateway has a certificate of a private authority cannot connect it, and the console can test
a connection only after saving it.

Solved when both forms take the authority's certificate and test what is typed before anything is stored.

## Requirements

Certificate authority of a connection:

- **R1.** An organization's own connection at an address of one's own takes certificates of authorities (PEM), like
  the platform's. They are trusted for this connection only, beside the system's, directly and through the
  outbound proxy.
- **R2.** The rest of the check stays: the name in the certificate, its dates and its chain. Nothing turns the check
  off, and it opens no address: a private one stays the platform's decision.
- **R3.** At most 20 certificates and 64 KB. Refused, in both forms: a certificate that is not an authority's, and
  anything that is not a certificate. A private key gets a sentence of its own, is not stored, and is not repeated in
  the answer, the audit or the log.
- **R4.** After saving, both pages show the name of each authority and the day it expires, and say so when it has
  expired.
- **R5.** The authority is part of the destination: another one, or none, needs the key and the extra headers again
  and ends the choice to send real data. The audit row has its fingerprint.
- **R6.** Certificates that do not read stop the call. The system's authorities are never used instead.

Test before saving:

- **R7.** Both forms test the values on the page. Nothing is stored or turned on, and no mark, choice or approval
  changes.
- **R8.** The checks are those of saving. The saved key and the saved extra headers go only to the destination they
  were saved for; for another one they are typed again, or the test says so and sends nothing.
- **R9.** Three tests at once, then one every five seconds, for each person, in the console too.
- **R10.** Every test of well-formed values is audited with who, the provider, the address, whether the values were saved ones, and the name
  of the result. Never a key, a header's value or a certificate.
- **R11.** A test in the console needs the confirmation of protected actions, because it can reach a private address.
  One confirmation is enough for the tests that follow within its window.
- **R12.** The console says what the organization's page says after a test that passes: whether the JSON option is
  taken and whether tokens are reported.

## Acceptance scenarios

1. **Private authority** (R1). `certificate` without the field, an answer with it. Another organization's connection to
   the same address still gets `certificate`.
2. **Still checked** (R2). With the authority: a certificate for another name and an expired one are refused.
3. **Private address** (R2). An organization's private address with an authority is refused as before.
4. **Refused** (R3). A server's certificate, plain text, 21 certificates, more than 64 KB, a private key alone and one
   behind a certificate: 400 and nothing stored. The private key's answer names it and holds none of it.
5. **A large bundle** (R3). 60 KB of authorities are saved in both forms.
6. **Shown** (R4). Name and day after saving; an expired one is marked.
7. **Another authority** (R5). Without the key: refused on save, nothing sent on test. With it: the choice to send real
   data has ended.
8. **Not readable** (R6). A stored text that is no certificate: no request.
9. **Unsaved test** (R7). The stored row is the same before and after, with platform AI off and on.
10. **Saved key** (R8). Address, format, sign-in, private switch, authority or headers changed and no key typed: "enter
    the key again", and no server gets a request.
11. **Limit** (R9). The fourth test in a row is refused with 429; another administrator's is not.
12. **Audit** (R10). One row for each test, without the key, the header's value and the certificate.
13. **Confirmation** (R11). Without one the console's test is refused; with one, the next test does not ask again.
14. **What is missing** (R12). A server without the JSON option and without usage: passes, two sentences.

## Data

- `tenant_ai_settings` gets `ca_pem` (empty: none). No row changes.
- `POST /api/v1/admin/settings/ai/test` takes the fields of the settings, or nothing for the saved ones, and
  answers 200 with `json_refused` and `usage_missing` instead of 204.
- Going back a version: a connection with an authority gets `certificate` and sends nothing.

## Out of scope

A client certificate for the connection.
