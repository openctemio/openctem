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
  organization's own key or model, the installation's connection, and the
  installation's connection for requests that may hold real data. The last two
  never clear each other.
- **A missing model is kept per model.** No credit and a refused key concern
  the whole connection and end at its next answer. A missing model ends only
  when that same model answers; another model's answer says nothing about it.
  If the model is changed instead, no end notice is sent and the quiet end
  below closes the state.
- **One notice when it begins.** The first refused call claims the notice.
  Later calls and other replicas send nothing, also when the reason changes
  from credit to key. If delivery fails, the next refused call tries again.
- **Once a day at most.** Two refusal notices about one connection are at least
  24 hours apart. A connection that refuses again within that time is told at
  its next refused call after it.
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

`ai_connection_refusals` holds one row per connection, and one per missing
model: reason, since, last refused call, whether people were told, when the
last notice was sent and when it ended. The row stays after the end so the
once-a-day rule holds.
