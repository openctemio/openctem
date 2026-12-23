### Behaviour change: DNS checks never ask a name server in a private range

- The attack-surface DNS checks first collect the answers for a domain and then judge them. What they find is the same.
  A name server with a private address is no longer asked, also when that range is opened for other platform requests;
  its delegation is then not judged. A check that ran out of time leaves the names it did not reach for the next run.
- Docs: server/docs/architecture/easm-dns-checks.md
