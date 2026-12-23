# AI connections through a gateway, first slice

- Status: Agreed (23 December 2026)
- Design: [ai-triage.md](../architecture/ai-triage.md), [outbound-requests.md](../architecture/outbound-requests.md)
- Builds on: [ai-masking-per-connection.md](ai-masking-per-connection.md), [ai-internal-platform-model.md](ai-internal-platform-model.md)

## Problem

Many organizations send AI requests through a gateway of their own. Today that works only when it speaks
OpenAI's Chat Completions and takes a bearer key. A gateway that speaks Anthropic's format or wants its key in
another header cannot be used, its errors read as "could not be reached", and the speed is fixed by the
installation at 20 or 60 requests a minute, too slow to check thousands of findings.

Solved when an administrator fills in one short form, presses Test, reads what is wrong in plain words, and
sets how fast the connection may be used.

## Requirements

- **R1.** Two kinds of connection have an address of one's own: "OpenAI format" (as today) and, new,
  "Anthropic format". Claude, OpenAI and Gemini at their own addresses stay as they are.
- **R2.** Connections from before keep working with nothing to do: same address, headers and body, byte
  for byte.
- **R3.** Sign-in for the two kinds: bearer key, a named header that holds the key, or no key. The default is
  bearer for the OpenAI format and `x-api-key` for the Anthropic format. Refused as a name: `Host`,
  `Content-*`, `Transfer-Encoding`, `TE`, `Trailer`, `Upgrade`, `Expect`, `Connection`, `Keep-Alive`, `Cookie`,
  `Proxy-*`, `X-Forwarded-*`, `Forwarded`, `Via`, `X-Real-IP`, `Accept*`, `anthropic-*`, `Metadata*`,
  `X-Aws-Ec2-Metadata-*`, `X-Google-Metadata-*`.
- **R4.** An address for the Anthropic format gives the same result with and without `/v1` and
  `/v1/messages` at its end. The rules for addresses stay: https and public for an organization, private only
  from the platform console, no query, no redirect followed.
- **R5.** A model name may also start with `@` or hold one, as gateways use it.
- **R6.** When the server refuses the JSON option, the request is sent once more without it, and the next
  requests to that address and model leave it out. The same for the two parameters handled today. Nothing
  that protects is ever left out: our instructions stay in their own place, and masking stays.
- **R7.** Every outcome in the table below has one code and one plain sentence. For an address of one's own,
  text from the other side is never shown, stored or logged.
- **R8.** An answer counts only when it is whole. A finish reason we do not know, an error inside an
  HTTP 200, and a body that breaks off are not answers.
- **R9.** `Retry-After` is followed, in seconds or as a date: the connection rests that long, between five
  seconds and five minutes at a time. `x-should-retry: false` and a used-up credit are not tried again.
- **R10.** Missing usage is estimated from what was sent and received and counts toward the monthly limit. It
  is never zero. This also holds for a request that was sent and got no whole answer.
- **R11.** "Requests a minute" is a field of the connection, beside "requests at the same time". Empty means
  today's value. The console has a second one: requests a minute for each organization. A change applies to
  the next request, without a restart.
- **R12.** "Test connection" says whether an answer comes back, whether the JSON option is taken and whether
  tokens are reported, with one sentence for what is missing and what that means. It sends fixed text only.
  A test that fails says in one plain sentence which of the problems below it is and what to do, in both languages.
- **R13.** A key belongs to one destination. A changed address, format, private network switch or sign-in needs
  the key again, in the organization's settings and in the console, also while the connection is off. Without
  it nothing is saved as ready to use and nothing is sent, a test included. The mark as internal model and the choice
  to send real data end.
- **R14.** The second approval for the platform's destination, where it is on, covers the kind and the sign-in
  too, and shows them.
- **R15.** Every change is audited with old and new values, the key excepted.
- **R16.** The Anthropic format at an address of one's own may get real data, or the mark as internal model, by
  the same rules as the OpenAI format.
- **R17.** On an address of one's own, another model also ends the choice to send real data and the mark,
  because a gateway can send each model somewhere else. The page says so before saving. A choice from before
  the upgrade stays in force until the model changes.
- **R18.** The platform's connection may name a certificate authority of one's own (PEM). It is trusted for this
  connection only, directly and through the outbound proxy. The certificate check cannot be turned off. A
  changed authority is part of the destination: it needs the key again and the second approval, where that is on.
- **R19.** "Time for an answer" is a field of the connection, 10 seconds to 10 minutes. Empty means today's value. Every
  limit on the way follows it: the request, the run that waits for it, and an assistant's step. A run keeps its
  claim while it waits.
- **R20.** Every run knows the model named in the answer, cut to 128 plain characters, so a check of many findings can
  pause when it changes.

## Errors

| What comes back | Code | What people read | Again? |
|---|---|---|---|
| 401 | `provider_auth_failed` | The address refused the key. | No |
| 403 | `access_denied` (new) | The key may not use this model, or a rule of the gateway blocked the request. | No |
| 402, or 429 with a credit or spending code | `provider_quota_exceeded` | The account behind this connection has no credit left. | No |
| 404 that names the model | `model_not_available` | This model is not there, or the key may not use it. | No |
| 404 or 405 otherwise, 3xx | `wrong_address` (new) | Nothing answers in this format at this address. | No |
| Status 200 with HTML or anything that is not JSON | `not_an_ai_answer` (new) | A web page answered instead of the AI, often a sign-in page or a proxy. With another status, the status counts. | No |
| 408, 504, no answer in time | `provider_timeout` | No answer in time. | Not at once: the question may still be running |
| 429 | `provider_rate_limited` | Too many requests. | After `Retry-After` |
| 500, 502, 503, 529 | `provider_unavailable` | The AI is away or has too much to do. | Once |
| 413, or 400 about the length | `input_too_large` | The question is too long for this model. | No |
| Error inside a 200, or finish reason `error` | By the code inside, otherwise `provider_unavailable` | As above. | No |
| Broken off, unknown finish reason, no text | `invalid_response` | The answer was not whole. | No |
| Cut at the limit | `answer_cut` | The answer was too long and was cut. | No |
| Content filter or refusal | `content_blocked` | The AI declined this content. | No |
| Certificate not trusted | `certificate` (new) | The certificate of this address is not trusted. | No |

Where a code exists today under another name, the existing name stays.

### What a failed test says

A test tells some cases apart that are one code for a run. The sentence is ours; the server's text appears nowhere.

| Problem | Name | What to do |
|---|---|---|
| Key refused | `auth_failed` | Check the key and where it goes. |
| No permission | `access_denied` | Allow the model for this key, or choose another. |
| No credit | `quota_exceeded` | Add credit or raise the limit there. |
| Model not found | `model_not_available` | Choose another model. |
| Address wrong | `wrong_address` | Check the base URL and the provider. |
| Address wrong or a web page, and no version such as `/v1` in the base URL (the two OpenAI formats) | `missing_v1` | Add `/v1`. |
| A web page answered | `not_an_ai_answer` | Check the base URL. |
| Answer in an unknown form, or not whole | `invalid_answer` | Check that the provider matches what the server speaks. |
| Request not taken | `request_not_supported` | Check the provider and the model. |
| Name not found | `name_not_found` | Check the spelling, and that the server can look it up. |
| Address not allowed | `blocked_address` | Turn the private network switch on. |
| Connection refused | `connection_refused` | Check the port, and that the AI server runs. |
| No connection in time | `no_connection_in_time` | Check the address, the port and the firewall between. |
| Not reached otherwise | `unreachable` | Check the base URL and the network. |
| Outbound proxy away or refusing | `proxy` | Check the proxy and its rules. |
| Certificate not trusted, expired or for another name | `certificate` | In the console, paste the authority's certificate; for an organization, a certificate of a public authority. |
| Asked, no answer in time | `timeout` | Try again, check that the model runs. |
| Too many requests | `rate_limited` | Try again in a moment. |
| Provider says it is away | `not_working` | Try again in a moment. |

The rows from "name not found" to "outbound proxy" are about an address before anything answered. They are for the
platform's administrators, in the console and the log. An organization reads one sentence for all of them, on save
(`AI_ADDRESS_REFUSED`) and on test (`blocked_address`): "This address cannot be used. Check it, or ask the platform
administrator to allow it." What a server answered is exact for both.

Tests, and saves that look an address up, are limited for each person: three at once, then one every five seconds.

## Acceptance scenarios

1. **Upgrade** (R2). Each of today's four kinds: address, headers and body are byte for byte the same.
2. **Anthropic format** (R1, R3). Through a gateway with the default sign-in, bearer, and a header `api-key`:
   the key is in that header only.
3. **Address** (R4). `https://gw.example.com`, `…/v1`, `…/v1/` and `…/v1/messages` call the same address.
4. **Refused header names** (R3). Each name in lower, upper and mixed case, and one with a line break: 400,
   nothing stored.
5. **Model names** (R5). `@cf/vendor/name` is saved; a name with a space or a line break is not.
6. **JSON option refused** (R6). A 400 that names `response_format`, as a parameter or in its text: two
   requests, then one for the next question. A 400 that names nothing we know: one request.
7. **Every error** (R7). For each line of the table a fake gateway answers that way in both formats: right
   code, right number of requests, and a marker in the server's text is in no answer, row or log line.
8. **Not whole** (R8). Error in a 200 with half an answer, unknown finish reason, closed connection: no
   verdict is stored, the tokens are counted.
9. **Retry-After** (R9). 40 seconds: no request for 40 seconds, over all servers, then one. A day: five
   minutes. A date in the past: five seconds.
10. **Others are not held** (R9). One organization's own gateway rests; another organization's calls go on.
11. **No usage** (R10). A monthly limit and a server that never reports usage: calls stop at the limit.
12. **Speed** (R11). 120 a minute: the 121st waits. Changed to 10: the next call follows it. The
    organization's share in the console holds one organization back and not another.
13. **Test** (R12). A server without the JSON option and without usage: passes, two sentences.
14. **Key again** (R13). A changed address, format, private network switch or sign-in without a key, on both
    pages, on and off: save and test say "Enter the key again", and no server gets a request.
15. **Mark and real data** (R13, R17). Both in force, then each change of 14, and another model: the next request
    is masked. A run already prepared sends nothing. After an upgrade with nothing changed, both still count.
16. **Second approval** (R14). On: a changed sign-in waits for the second administrator.
17. **Redirect, private address** (R4). The other host gets no request; an organization's gateway at a
    private address is refused.
18. **Going back a version** (R1). The version before refuses the Anthropic kind as unknown and sends nothing.
19. **Who may** (R15). A member without the right gets 403 for save and test; the audit rows hold no key.
20. **Own certificate authority** (R18). A gateway with a private certificate: `certificate` without the
    authority, an answer with it. Another connection does not trust it. Text that is not a certificate, or
    holds a private key, is refused.
21. **Slow model** (R19). An answer after five minutes with the field at six: it arrives once, nobody else takes the
    run, and the question is sent once. With the field at one minute it ends as `provider_timeout` after one.
22. **Another model answered** (R20). Asked `fast`, answered `vendor-x-mini`: the response says so.
23. **Real gateway.** A gateway container with a fake model behind it: triage and an assistant answer, in both
    formats.

24. **What a failed test says** (R12). Every row of the second table, in every format, with a marker in the server's
    text: the right name, one sentence of our own for each name, the marker nowhere. A closed port and a certificate
    nobody trusts also with real connections.
25. **One sentence for an address** (R12). For an organization, an unknown name, an address that is not allowed, a
    refused connection, no connection in time and a proxy that says no: the same status, code and sentence, on save
    and on test, and the reason in the log.
26. **The switch is named** (R12). A private or http address with the private network switch off is refused on save,
    and the refusal names the switch. In the console a name that does not exist is refused as "not found".
27. **Limits** (R12). The fourth test or save of an address in a row waits, for the same person also in another
    organization. Other people and other settings do not wait.

## Permissions and isolation

As today: `settings:write` with a recent sign-in for the organization; super admin, fresh confirmation and a
reason for the platform.

| Threat | Control |
|---|---|
| A stored key is sent to another server | R13, R14, no redirects |
| A server's text carries instructions or a secret into pages and logs | R7 |
| A header name is used to reach something else | R3 |
| No usage, so the limit never closes | R10 |
| A gateway stops everybody with a long `Retry-After` | R9; an organization's own connection rests alone |
| A high speed spends the budget at once | The monthly limit is checked before every call |

## Data

- Migration, only additions to `tenant_ai_settings`: `sign_in` (empty: the default of the kind; `bearer`, `none`: no
  key, or the name of a header) and `calls_per_minute` (empty: today's value, 1 to 6,000). The check on `provider` takes one more
  value, `anthropic_compatible`. No row changes.
- One more field, `answer_seconds` (empty: today's value, 10 to 600).
- The platform's setting `ai.platform` gets the same fields, `tenant_calls_per_minute` and `ca_pem`.
- Requests a minute are counted by each API process, as today. With three processes a connection can get three times
  the number. The documentation says so.
- What the server learned about the JSON option is kept in memory; after a restart it costs one request.

## Interface

One form, in Settings > AI and in the console: provider, address, model, key. "Advanced", closed: sign-in,
requests at the same time, requests a minute, time for an answer, and in the console the certificate authority. Under the address one line: "Requests go to
https://…/v1/messages". English and Vietnamese; pictures at 1440 and 390 before the push.

## Out of scope

OpenAI's Responses format, Gemini at an own address and extra headers (next); tool calls of the API (the assistant asks for tools in its JSON answer);
streaming from the model (an answer is checked before anybody sees it).

## Open questions

| Question | Answer |
|---|---|
| May the Anthropic format get real data or the mark? | Yes, by the same rules (R16). |
| Does another model end them? | Yes (R17). |

## Tests

One per scenario, written before the code, with a fake gateway that can answer every line of the table in
both formats.
