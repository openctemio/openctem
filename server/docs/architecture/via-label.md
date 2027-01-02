# The label on everything an AI agent does

Everything an AI agent changes is stored with a label that says which agent it was and for whom. The label comes from
the credential of the request. Nobody can leave it out, choose it or remove it.

Code: `pkg/domain/vialabel` (the label), `internal/infra/postgres/via_label.go` (hands it to the database),
migrations `via_labels` and the files after it (table, columns, triggers, indexes).

> Shipped: the label in the database and in the audit log; in the API, with a filter; in the audit and findings exports;
> in the console on the history and comments of a finding, with the filter "AI took part"
> ([spec](../specs/via-in-history.md)).
> Planned: showing it on approvals, tasks and scans, and in notifications.

## Who gets a label

| Request | Kind | Person | Agent |
|---|---|---|---|
| An application a person connected over MCP | `connected` | that person | the application's name, and its publisher when its client id is a web address |
| The built-in AI agent, a person gave it the work | `ai_agent` | that person | the AI agent's name |
| The built-in AI agent, ran by itself (a schedule, an event, a rule) | `ai_agent`, `automatic` | who answered for it at that time; none for a team | the AI agent's name |
| An API key | `api_key` | the key's owner, if any | the key's name |
| A person in the console, a scanner, a job | none | | |

The application chooses its own name, so the label also stores whether somebody else vouches for it (`verified`): the
host that publishes it, or the organization that registered it. An application that registered itself is not verified.

## How it is written

```mermaid
flowchart LR
  cred["Credential<br/>token, key or AI agent run"] --> ctx["Label in the request context"]
  ctx --> db["postgres.DB<br/>begin_via_label() in the transaction"]
  db --> set["Transaction setting<br/>openctem.via_label"]
  set --> row["Trigger: via_id on the row"]
  set --> audit["Trigger: metadata.via_label in the audit entry"]
```

1. The middleware (or the AI agent's executor) puts the label in the request context.
2. Every transaction the request opens calls `begin_via_label`, which finds or creates the row in `via_labels` and sets
   `openctem.via_label` until the transaction ends. A statement outside a transaction gets one of its own.
3. A trigger on each labeled table copies the setting to `via_id`. It does not matter which code, database function or
   other trigger writes the row, so a feature that has never heard of labels is labeled too.
4. The audit entry gets the label in `metadata.via_label` before it is chained, so the chain check covers it.
   Only that trigger writes the key. A value a writer put there itself is kept beside it as `via_label_given`, also on an
   entry without a label, so nothing recorded is lost and a person's entry never looks labeled.

The first transaction that uses a new label (a new agent, key, person or name) holds it until it ends: another request with
the same label waits for it, because both would create the same row. Every later use only reads the row. Imports commit
per batch, so the wait is short.

It fails closed: if the label cannot be stored, the transaction fails and nothing changes. A query on the pool cannot carry
the label. When it would write a labeled row, for a person it runs as before and for an agent or key it is refused. That
covers statements that write such a table, tables whose triggers lead to one, and calls of a database function that writes one,
however many functions and triggers lie between. The lists (`labelGuarded`, `labelGuardedFuncs`) are compared with the
schema by a test. No code runs such a query; a statement that writes and returns rows uses one of these:

| Need | Use |
|---|---|
| one row back (`INSERT ... RETURNING`, a function that writes) | `DB.WriteRow` |
| several rows back | `DB.WriteRows`; its `Err` commits, so call it once after the loop |
| several statements | `DB.Transaction` |

## Rules the database enforces

- `via_id` never changes after the insert, and only a transaction that carries a label may set it.
- A row can only point to a label of its own organization.
- A row in `via_labels` never changes. A new name makes a new row, so history keeps the name of that time. One
  exception: deleting a person's account clears the person.
- Disconnecting an application or deleting an AI agent or a key does not touch the label.
- Deleting an organization removes its labels and its labeled rows, in whichever order the database runs the cascades. The
  order differs between databases. It does not matter as long as every labeled table has its own key to `tenants` with
  `ON DELETE CASCADE`: then all of them go before any key to a label is checked.

The person on the label of a request an AI agent made does not approve that request, unless the agent ran by itself. The
approval policy reads this from the label (`APPROVAL_BY_GIVER`), so no request field can change it.

These rules protect against mistakes and against the application's own code paths. They do not protect against somebody
who administers the database.

## Tables

- **Labeled:** `finding_activities`, `finding_comments`, `finding_status_approvals`, `finding_severity_requests`,
  `finding_retests`, `remediation_tasks`, `remediation_task_events`, `scan_runs`, `scan_approval_requests`,
  `pentest_retests`, `notifications`, `notification_outbox`, `asset_state_history`; and `audit_logs` through `metadata.via_label`.
- **Contributors** (the agents that worked on a finding or task) are read from its timeline; there is no second copy to
  keep in step when findings merge.

Rows written before the upgrade have no label.

## Reading it

The API returns the label as `via` on the record: `{id, kind, name, publisher, verified, suggested, automatic, person,
former_member}`.

- **The name of that time.** A person is shown under the name they had when the record was written. `user_former_names` keeps
  the name a rename replaced; a trigger on `users` fills it and empties it when the account is erased. A page reads the
  former names of its people with one query ([spec](../specs/via-person-and-names.md)).
- **Ran by itself.** With `automatic` the person answers for the agent and did nothing: the agent comes first.

- **Always read with the viewer.** `vialabel.Reader` takes who reads. The client of a pentest campaign gets no label on
  what they read as the client (the finding, its timeline, comments, retests and requests, and tasks that hold it),
  whichever page asks. The team and administrators do.
- **Never without.** When the labels cannot be read, the answer is 503 `VIA_LABELS_UNAVAILABLE`, not the records without
  them. A decision on a scan approval reads the label first, so nothing is decided and then hidden.

| Filter `via=` | Finds |
|---|---|
| `any` | what any AI agent did; API keys are not agents |
| a label's `id` | what that agent or key did, under every name it had and for every person |

It is on the lists of findings (also counts, groups, search and export), a finding's timeline, approvals, scan approvals,
scan runs, remediation tasks and the audit log (also its export). A finding or task matches when an entry of its timeline has
the label. A label of another organization finds nothing. A campaign's client finds nothing of that campaign with it, so the
filter does not tell what the label hides.

The findings export has a column `via`: the AI agents that worked on the finding, last one first. The pentest campaign export
goes to the client and names nobody.

The findings filter collects the finding ids first (`= ANY(ARRAY(...))`). As `IN (subquery)` the planner may walk every
finding in list order and probe its timeline, which takes seconds for an agent that touched few of them.

Measured with 400,000 findings and 2.5 million timeline entries of one organization, first page: no match 2 ms, one agent
0.07 s, 10,000 matches 0.2 s, 300,000 matches 3.3 s (with `IN`: 7.4 s for no match, 1 ms for 300,000). The time grows with the
matches, so an API key that worked on many more findings can reach the list's 5 s limit; then another filter narrows it.

## Adding to it

- **A new table that records who did something:** add `via_id` and the two triggers as the `via_finding_activities` migration
  does, and add the table to `labelGuarded`, and give it its own cascading key to `tenants` (`TestViaLabel_LabeledTablesGoWithTheOrganization`).
- **A new database function that builds SQL at run time (`EXECUTE`):** no test can read what it writes. Check that it writes no
  labeled row and add it to `checkedDynamicSQL` with the reason. `TestViaLabel_NewDynamicSQLIsChecked` reads the migration
  files, needs no database and names the migration, so it fails in the pull request that brings the function.
- **New code that writes:** use `postgres.DB` as above. `TestViaLabel_NoWriteGoesAroundTheLabel` fails when a repository uses
  the inner `*sql.DB`, and `TestViaLabel_NoQueryWritesOutsideATransaction` when a query on the pool writes a labeled row.

## Tests

`internal/infra/postgres/via_label_db_test.go`: every way a repository writes, rows written by database triggers, refusals
to forge, change or remove, the built-in AI agent. `internal/app/audit/via_label_chain_db_test.go`:
labeled and unlabeled entries written through the audit service verify as one chain. `via_label_gate_test.go`: no write goes
around the label, and no code writes its audit key.
