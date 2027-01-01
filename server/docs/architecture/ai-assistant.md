# In-product assistant

Status: shipped, off by default for every organization.

In the web console a round button in the lower right corner opens a window that
floats above the page (a sheet from below on a phone). `/me/bootstrap` says
whether the person may ask, so a page load sends no request for the assistant.
While the assistant is not switched on, or no AI provider is set up, nobody gets
a button, administrators included: it is set up in **Settings > AI**. A used up
budget keeps the button, which says when it starts again.
Who is not on [the list of who can use AI](../specs/ai-access-list.md) gets no
button either (`no_ai_access`), administrators included. The list is read again
before each call of the model, and one that cannot be read refuses.
The code loads when the window is first opened. The window belongs to the shell:
it stays from page to page, and closing it keeps the conversation and lets an
answer finish. Only Stop ends an answer. What the window shows and does is in
[the specification](../specs/in-product-assistant.md) (R17, R20 to R29).

A signed-in person asks questions about their organization's data (findings,
assets, scope, campaigns, vulnerabilities, remediation, scans, sensors, their
own work) and about how to use the product. Answers are read-only and link to
the records they come from.

## The permission rule

**The assistant acts with exactly the asking person's permissions, never
more.** This is a security floor, not a setting.

- Every tool call runs through the same authorization as the person's own REST
  request: the same tenant, permission, module, data scope (groups, business
  units, ownership, grants), pentest campaign membership, TLP limit and field
  masking. A value the person sees masked reaches the assistant masked.
- There is no service account, no AI agent principal and no elevated path. The
  assistant never reads with another identity, and no tool result is cached
  between calls or shared between people.
- The person's current session decides. Permissions are checked when each tool
  is called, not when the conversation starts: a permission revoked between two
  calls refuses the next one, and a revoked session ends the answer.
- The assistant uses the tenant session only. Platform console powers are never
  reachable from it, and an API key or MCP connection cannot call it.
- The person must be on the [list of who can use AI](authorization-matrix.md#who-can-use-ai),
  asked with every message and while an answer is written. Who left it still reads,
  stops and deletes their own conversations.
- Read tools only. A tool that changes data or files a request is not part of
  the assistant's tool set.

Where the assistant gets less than the REST endpoint, it is deliberate and
never the other way round:

- pentest campaign data is read with campaign membership only (no
  administrator override) and within the organization's TLP limit for AI
  applications;
- every result passes the MCP result guard, which removes hidden text and
  redacts secrets.

## How it is enforced

The assistant calls the MCP tool registry through a view bound to the
person's request (`SessionTools`, `server/internal/infra/http/handler/assistant_tools.go`).

| Step | Code |
|---|---|
| Only a person's own session (no `oct_` key, no MCP connection, a user and a tenant present) | `sessionCaller` |
| Only read tools somebody classed (`Write` and `Propose` tools, and a new tool without a data class, answer as unknown) | `sessionReadTool`, `sessionToolClasses` |
| The person's rights now: before each model call, before each tool call and before the answer is shown, the request's own middleware chain runs again on its original context (sign-out, membership, organization access, SSO and IP rules, permissions, data scope) | `middleware.WithSessionRecheck`, `personSession.Refresh` |
| Scans, sensors, the scope summary and the vulnerability catalog are read by sending the person's own GET through the API's router | `assistant_rest_tools.go` |
| Module gate, then the permission, at call time on the context of the call | `toolGate` (shared with MCP) |
| The executor reads with the person's data scope and the administrator bypass their REST request has; a delegated credential never gets the bypass | `callerIsAdmin` |
| Result guard and size cap | `execTool` (shared with MCP) |
| Audit of every call (`assistant.tool_called`, sanitised arguments, never results) | `SessionTools.audit` |

MCP keeps its own behaviour: an `oct_` key or MCP connection reads with the
key's scopes and never with the administrator bypass.

Tests: `assistant_tools_test.go` (session only, read tools only, permission
revoked between calls, delegated credentials never admin) and
`assistant_tools_parity_db_test.go` (same rows as REST for an administrator, a
data-scoped member and a member with no scope row; out-of-scope and
other-tenant findings answer not found; a secret never reaches the assistant in
clear).

`internal/server/assistant_db_test.go` runs the whole stack (router, tokens,
database, Redis) with a scripted model: each tool shows the same records as its
REST endpoint for an administrator, a data-scoped member and a person without
the permission; a data scope, a permission, a session and a membership removed
between two calls each refuse the next one; a conversation answers 404 to
everyone but its owner.

## One question

`POST /api/v1/assistant/conversations/{id}/messages` answers inside the
person's own request, as server-sent events. There is no job and no worker.

| Event | Data |
|---|---|
| `step` | the model is working |
| `tool` | a tool ran: its name, how many rows it read, or a refusal code |
| `answer` | the checked answer (`AssistantMessageResponse`) |
| `error` | `counted`, and a code: `timeout`, `too_many_steps`, `too_many_records`, `canceled`, `session_ended`, `access_changed`, `assistant_off`, `no_ai_access`, `budget`, `provider_error`, `provider_refused`, `model_not_available`, `no_credit`, `platform_no_credit`, `unreadable_reply`, `internal` |
| `done` | the end |

The service (`internal/app/assistant`) holds no repository of findings or
assets. It gets one `Session`, bound to the request, and reads only through
it. It asks the organization's AI provider for one JSON object at a time: a
tool call or the answer.

The answer is sent whole, after the checks below: they need the complete text,
and an unchecked link or citation must never appear, not even for a moment.

### What the model is sent

- Only tools whose data class is within the organization's ceiling. `restricted`
  counts only for the AI connection it was chosen for
  ([where it may go](ai-use-cases.md#where-restricted-may-go)); at another one it is `internal`.
- Results without raw evidence, requests and responses, code and the pentest
  write-up, unless the ceiling is `restricted`; never a secret.
- Findings as the Findings page shows them by default (open, no compliance
  checks, informational ones by the page's rule), with the count of what that
  default left out. Nothing outside the person's data scope is counted.
- The question with any secret in it masked, before it is stored as well.
- While `restricted` data is sent, results, tool arguments and earlier exchanges
  are masked in full, whatever the masking policy leaves out.
- Names, hosts, addresses and e-mail addresses masked under the organization's
  masking policy with a key made for this answer; the real values go back in
  on the platform. The policy is the organization's and applies to every AI
  provider and model alike. If it cannot be read, nothing is sent. A name in the
  question that no pattern recognizes and no result has named yet is sent as
  typed.
- What the person has open: a record's type and id, or the filters of the list
  without typed text. It is stored with the question (`ai_assistant_messages.page`),
  and an earlier question goes to the model with its own, so "and this one?" is
  understood after the person moved on.
- Earlier questions and answers of the conversation, up to the class of data in
  force now. Each answer keeps the most sensitive class it could be written from
  (`ai_assistant_messages.data_class`). When an administrator lowers the class, or
  the organization goes to a model that gets less, the last answer above the class
  and everything before it stay readable for the person and are not sent.
  `not_sent_up_to` in the conversation, and in the `answer` event, is the id of that
  answer. It follows from the settings alone. An answer from before the class was
  kept counts as `restricted`. If the class is raised again, all of it is sent
  again.
- The same inside one answer: the class is read again before each model call, and a
  tool result read while more was allowed is left out of the calls after a change.
- Every result, and every earlier answer, inside a tag whose name is random for
  this answer. `<` cannot appear in the data, so no stored text can close it.

### What is done with the answer

- The model may list up to five records under its answer, each with one line of
  reason. Only records read in this answer stay; title, severity, asset and due
  date are the record's own. A reason goes through every check of the text.
- The model is told which areas the person's permissions close, by name, never by
  what the organization has. If the question needs one, the product says which
  permission is missing; the model's own words are not used.
- A link exists only as a citation `[[type:id]]` of a record read in this
  answer. The server builds its address from the type and id. Markdown links,
  images and HTML from the model are removed, an address in the text becomes its
  host, and then the characters that open an image, a link, a link definition
  or a tag are pulled apart. So a form the removal does not know is still plain
  text in any Markdown renderer. The console, as a second line, draws no image
  and no link but the citations.
- Every number must appear in a result or the question; otherwise the answer
  is marked (`unchecked_numbers`).
- Where the number comes from a findings list the console can show, its filter
  stands under the answer as chips and a link opens the page. The link says what
  the page would otherwise assume (open ones, without checks), and is left out
  when the page would show another number. Taking a chip away asks
  `GET /findings` again from the browser as the person: no model runs, nothing is
  stored and no question is counted.
- When a read held only part of what matches, or the lists' default left
  findings out, the answer is marked (`part_of_data`, `left_out`).
- A record the text names without citing is added to the citations. All are
  stored (up to 1,000) and decide whether the answer may be shown; 50 are
  listed. An answer that uses more is not kept (`too_many_records`).
- The person must still be able to open every cited record and run every tool
  used; otherwise the answer is not shown (`access_changed`).

### Limits

| Limit | Value |
|---|---|
| Tool calls in one answer | 6 |
| One model call | 60 seconds, 24,000 input tokens |
| One answer | 120 seconds, 120,000 tokens |
| Questions of one person | the organization's hourly and daily limits; a question the provider failed is given back |
| Answers of one conversation | one at a time (409 `ASSISTANT_ANSWER_RUNNING`) |
| Answers open on one API instance | 3 a person, 100 in all |
| Tokens of the organization | the monthly tokens of whoever pays (the platform's budget, or the organization's own stop for its own key), checked before each call |

The question counter and the running answers live in Redis (memory without
Redis). If the counter cannot be read the question is refused (503).

An answer stops when the person closes the request, or from any tab with
`POST .../cancel`. It is stored as `canceled`; at the time or step limit as
`partial`, with the records read so far. If the provider fails or is still
silent at the time limit it is stored as `failed`.

### Reopening a conversation

`GET /api/v1/assistant/conversations/{id}` reads each cited record again as
the person, and checks that each tool used is still theirs to run. An answer
that fails comes back without its text (`hidden`); the question stays. A hidden
answer is not given to the model as history. If access cannot be checked the
request fails instead of showing the text.

Offboarding a member deletes their conversations in that organization.

### Proxies

The stream needs each hop to pass it on as it is written. The web console's
API proxy does for this route only, and passes the browser's abort on; the
response carries `Cache-Control: no-transform` and `X-Accel-Buffering: no` for
the proxy in front. A comment every 10 seconds keeps idle limits away. The
request and write time limits of the API are longer for this route alone.

## Product help

`search_help` searches the public guides, built into the API, so it needs
neither the network nor any access of the person. `make help-index DOCS=<docs
checkout>` rebuilds the index; it records the documentation commit it was
built from. Rebuild it with each release.

## Audit and metrics

- `assistant.tool_called` for each tool call, `assistant.question_asked` for
  each question: the person, the agent (`assistant`), the connection
  (`platform` or `own`), provider, model, tokens, tools, how it ended. Never the
  question, the answer or a result.
- `openctem_assistant_questions_total{status}` and
  `openctem_assistant_unchecked_numbers_total`.
