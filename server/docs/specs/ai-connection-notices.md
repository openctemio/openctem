# Notices when an AI provider refuses calls

A provider that refuses the account (no credit), the key or the model stops
every AI answer and check that uses the connection. The people who can fix it
are told once when it begins and once when it ends.

## Rules

- **What counts.** Only a real call counts. No credit, a refused key or access,
  and a model that is not there. Rate limits, time outs, provider errors and a
  refused question say nothing about the connection and are ignored. The
  connection test in the settings is not counted.
- **One connection, one state.** The state is kept per connection: an
  organization's own key or model, the installation's console or environment
  connection, or the platform budget connection.
- **One notice when it begins.** The first refused call claims the notice.
  Later calls and other replicas send nothing. A changed reason (credit, then
  key) is a new notice. If delivery fails, the next refused call tries again.
- **One notice when it ends.** The first call the connection answers after a
  notice sends "answers again". Without a notice before, nothing is sent.
- **Quiet end.** After seven days without a refused call the state is treated
  as over, so a later refusal is told again.
- **Asking again.** Every new question or run calls the provider again; nothing
  is blocked by the stored state.

## Who is told

| Connection | Told | Where |
|---|---|---|
| the organization's own | administrators of that organization | in the app, linking to the AI provider settings |
| the installation's | platform administrators | the platform notice channels |

An organization's notice stays inside that organization. The platform notice
names no organization. No notice holds a key, an address or the provider's
answer.

## In the assistant

A question that ends for lack of credit shows what happened and who can fix
it: `no_credit` for the organization's account, `platform_no_credit` for the
installation's. Neither counts against the person's limit, and both offer
asking again.

## Storage

`ai_connection_refusals` holds one row per refusing connection: reason, since,
last refused call, and whether people were told. The row is removed when the
connection answers.
