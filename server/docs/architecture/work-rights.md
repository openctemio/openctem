# Rights of work that outlives its request

Some work goes on after the request that started it has been answered, for
example a bulk change of thousands of findings. Its author's access can change
meanwhile. Such work asks `workrights.Checker` before every step that changes
something.

## The check

```go
actCtx, rights, err := checker.Check(ctx, workrights.Work{TenantID, PersonID, Permissions})
```

| Answer | Meaning | What the work does |
|---|---|---|
| a context and rights | The person may go on | Runs the step with `actCtx`, and asks `rights.Has` instead of a value stored at the start |
| `*workrights.Refusal` | `person_inactive` (membership or account ended) or `permission_lost` | Starts no further step, keeps what is done, and says why it stopped |
| `workrights.ErrUnread` | The rights could not be read, also after three more tries | Does not run the step, and does not call it a lost right |

`actCtx` carries the person's role, permissions and permission check as they
are now, and none of the data access answers kept for the request
(`middleware.BindWorkRights`, `datascope.WithNewRequestMemo`). Data the person
can no longer reach is left out by the step's own reads, so it is skipped and
counted and does not stop the work.

## Rules

- Ask before each step (a chunk of about 100 items), never once per item and
  never once for the whole job.
- Access lost and given back between two steps does not stop the work.
- The check and the step are not one transaction: the step in progress may
  finish after the loss.
- Work started with an API key or an application token is refused: the
  credential is narrower than its person.
- Cost: two statements for an owner or administrator, three for anyone else,
  plus the data access lookup of the step.

Used by: bulk changes of findings by filter, and bulk dismiss
([findings-bulk-by-filter.md](findings-bulk-by-filter.md)).

## Key files

- `server/internal/app/workrights/workrights.go`
- `server/internal/infra/http/middleware/work_rights.go`
