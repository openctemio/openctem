# AI connections through a gateway, second slice

- Status: Agreed (23 December 2026)
- Design: [ai-triage.md](../architecture/ai-triage.md), [outbound-requests.md](../architecture/outbound-requests.md)
- Builds on: [ai-api-standards.md](ai-api-standards.md). Its rules for addresses, answers, errors, limits and
  audit hold here too.

## Problem

After the first slice a gateway can speak OpenAI's Chat Completions or Anthropic's Messages, with one key. Some
speak only OpenAI's Responses or Google's Gemini format, and some want a key of their own beside the key of the
provider behind them.

Solved when an administrator can connect such a gateway with the same short form and the same test.

## Requirements

- **R1.** Two more kinds of connection have an address of one's own: "OpenAI Responses" and "Gemini format".
  Each of the four kinds can be left out of a release without changing the others.
- **R2.** The Responses format always sends `store: false`: the provider keeps requests otherwise. When a server
  refuses it, the call ends and says so; it is never sent without it.
- **R3.** An answer in the Responses format counts only with the status `completed`, one in the Gemini format only
  with the finish reason `STOP`. Reasoning and comments on the way are not part of the answer.
- **R4.** The Gemini format puts the model into the path of the request. It is escaped as one part, and a name
  with a part `.` or `..` is refused.
- **R5.** The default sign-in is bearer for Responses and `x-goog-api-key` for Gemini.
- **R6.** A connection at an address of one's own may have up to 10 extra headers. The values are encrypted like the
  key and never returned, logged or audited; pages and audit show the names.
- **R7.** The names refused for the sign-in are refused here too, and so are `Authorization` and the header that
  holds the key. A value is one line of printable characters, at most 2,048. A refusal does not repeat the value.
- **R8.** Extra headers belong to the destination, because a gateway can choose the receiver from one:
  - another provider, address or sign-in needs their values again, and other headers need the key again;
    without them nothing is saved as ready to use and nothing is sent, a test included;
  - a change ends the choice to send real data and the mark as internal model;
  - for the platform's connection a change needs the second approval, where that is on. The approval shows the
    names.
- **R9.** Extra headers that cannot be decrypted stop the call. It is never made without them.
- **R10.** Nothing about a finding, a person or an organization goes into a header.
- **R11.** What was learned about a server (which optional parameters it refuses) is kept for each address, model
  and set of extra headers.

## Acceptance scenarios

1. **Answers** (R1, R3). A gateway in each format answers: the text is read, the tokens are counted.
2. **Not whole** (R3). Each other status or finish reason, a refusal and an error inside a 200: not an answer.
3. **`store` refused** (R2). One request, `request_not_supported`, no second one.
4. **Model name** (R4). `a/b` stays one part of the path; `a/../../admin` is refused.
5. **Two keys** (R6). Bearer key and `x-gateway-key`: both arrive, also when the request is sent again. The settings
   return the name and never the value.
6. **Refused headers** (R7). Each refused name in lower, upper and mixed case, a value with a line break, an eleventh
   header: 400, nothing stored.
7. **Kept** (R6). A change that leaves the headers out, or sends the same ones again, keeps them and the key.
8. **Another destination** (R8). Another address without the header values, or other headers without the key: refused,
   on both pages; a test sends nothing.
9. **Mark and real data** (R8). A request to the model marked as internal carries the headers; when they do not
   decrypt nothing is sent. Headers added, changed or removed: both end, and the audit row says so without a
   value.
10. **Second approval** (R8). Another value under the same name asks for it. The same headers do not.
11. **Not readable** (R9). Headers that do not decrypt: no request.
12. **Key change** (R6). After the installation's encryption key is changed with `rekey`, the headers still work.
13. **Another receiver** (R11). A server that refused the JSON option for one set of headers is still asked with it
    for another.
14. **Real gateway.** A local gateway container with a fake model behind it answers in each format it speaks.

## Permissions and isolation

As in the first slice: owner or administrator with `settings:write` and a recent sign-in for an organization; a super
admin with a fresh confirmation and a reason for the platform.

## Data

- `tenant_ai_settings` gets `headers_enc` and `header_names`; the check on `provider` takes `openai_responses` and
  `gemini_compatible`. No row changes.
- The platform's setting `ai.platform` gets `headers_encrypted`, `header_names` and `headers_fp`, a keyed fingerprint
  for the approval.
- Going back a version: a connection of a new kind, or with extra headers, is turned off by the down migration. Without
  running it, a version from before calls the same address without the extra headers; the documentation says to
  remove them first.

## Interface

The same form as before. "Advanced" gets "Extra headers": the saved names and "Change", or "Add a header" with a name
and a value. English and Vietnamese.

## Out of scope

Tool calls of the API, streaming from the model, tokens that must be renewed, client certificates, signed requests and a
query in the address.

## Tests

One per scenario, written before the code. Scenario 14 is run by hand with a container.
