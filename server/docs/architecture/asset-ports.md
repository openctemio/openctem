# Open ports of assets

`asset_ports` lists, for every asset, the open ports it answers on, so the
asset list can filter by port and service with one index lookup and show an
Open ports column without walking edges per row.

## Where the rows come from

A port scan stores each open port as a service asset with sub type
`open_port` (properties `port`, `transport` or `protocol`, `service` or
`name`) that its address exposes (`ip_address -exposes-> service`). From
those facts an asset answers on a port when it is:

- the `open_port` service itself;
- the address (or host) that exposes it;
- a name that resolves to that address (`resolves_to`, one hop).

Only live, active open ports with a port number from 0 to 65535 count.
Transport is `tcp`, `udp`, `sctp` or empty; the service name is lower case,
at most 64 characters. The rows are derived data: they never hold anything
the assets and edges do not.

## How they stay current

AFTER triggers queue an asset in `asset_port_queue` when:

- a service asset is created;
- a service, address or host changes type, sub type, status, deletion or
  one of the port properties;
- an `exposes` or `resolves_to` edge is created, changed or deleted (both
  ends).

The `asset-ports` controller drains the queue every 10 s in batches of 500
(`FOR UPDATE SKIP LOCKED`, so replicas can run side by side). For each
claimed asset it rewrites the rows of the asset, of the addresses that
expose it and of the names that resolve to any of those, in chunks of 2,000
assets. Metrics: `openctem_asset_ports_queue_depth`,
`openctem_asset_ports_refreshed_total`. The migration queues every live
service asset once, so the worker fills the table after deploy.

### Replicas side by side

Two batches never claim the same queued asset, but the assets they rewrite
overlap: ports on one address share that address and the names that resolve
to it. A batch therefore first lists every asset it will rewrite, in every
tenant it claimed, and takes their transaction locks in a single statement
ordered by the lock key (each (tenant, asset) maps to one of 256 lock
buckets, so a batch never holds more than 256 locks); only then does it
delete and write rows. Every batch takes the shared assets in the same
order, so two batches wait for each other instead of deadlocking; batches
whose assets share no bucket still run side by side. The domain membership worker
does the same (`internal/infra/postgres/queue_lock.go`), and it puts an
overflow asset back in its queue only when no row for it is there, so it
never waits on another batch's claim.

### Deleting an organization

A batch takes queue rows and then writes rows of their assets in the same
transaction; deleting the organization holds the assets and then removes the
queue rows. Both therefore take one lock per organization first
(`internal/infra/postgres/organization_delete_lock.go`): batches share it, a
deletion holds it alone.

- A deletion waits for the batches that run, then clears the queue rows
  (`asset_port_queue`, `asset_domain_queue`, `dash_dirty_assets`,
  `dash_dirty_parked`, in this order), then the organization.
- A batch never waits: it takes nothing from an organization that is being
  deleted and goes on with the others. If the deletion fails, the rows are
  still queued.
- The dashboard facts worker and its full runs take the same lock.
- A deadlock with anything else changes nothing, and the deletion is tried
  again once.
- Before the organization goes, the rows that keep others from being deleted are
  released (`organizationReferrers`). Postgres fires cascades by name, in an
  order that depends on object numbers, so without this the deletion could be
  refused on a server that has run for long. A test forces both orders, and
  another finds new keys of this kind.

### A batch that cannot finish

A batch claims, rewrites and deletes its queued assets in one transaction, so
a batch that runs out of time is rolled back; claiming the same oldest rows
again would stop again on every tick and nothing behind them would drain.
This controller and `asset-domain-membership` share one drainer
(`internal/infra/controller/bounded_queue.go`):

- every batch's statements stop at the time left in the tick's budget (at
  most 30 s here, 60 s for domain membership), never later than the tick
  itself, and no batch starts with less than 1 s left;
- a batch that stops is rolled back (nothing lost) and the next one claims a
  quarter as many assets (500, 125, 31, 7, 1), doubling again after batches
  that finish;
- when a batch of one asset still stops, that asset is deferred: its
  `enqueued_at` moves 5 minutes ahead, claims take only due rows, and the
  rest of the queue drains. It is processed when due, like any other row.

Counted in `openctem_asset_queue_batch_stops_total{queue}` and
`openctem_asset_queue_deferred_total{queue}`; each deferral is logged
(`asset queue: asset deferred`) with the tenant and asset. An asset deferred
over and over is one whose dependents (for example a shared-hosting address
with very many names) take longer than the bound: report it with the
asset's relationship count.

## Isolation

Both tables carry `tenant_id` with composite foreign keys to
`assets (tenant_id, id)` for the asset and the port asset (`ON DELETE
CASCADE`), so a row can never pair assets of two tenants. Every statement of
the worker is pinned to one tenant. Reads join the table on the caller's
tenant and go through the caller's data scope like every list filter. An
asset merge drops the merged assets' rows and queue entries and queues the
kept asset (`asset_merge_plan.go`).
