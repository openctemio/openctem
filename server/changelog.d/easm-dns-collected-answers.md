### Behaviour change: DNS checks never ask a name server in a private range

- A name server with a private address is not asked any more, also when that range is opened for other platform requests.
  If a delegation cannot be judged for that reason, the asset's Coverage says "Not checked" with the name server and its
  address, and an exposure found earlier stays open.
- When a check runs out of time, the names it did not reach go first in the next run. Before, every name was asked on its own.
- Docs: server/docs/architecture/easm-dns-checks.md
