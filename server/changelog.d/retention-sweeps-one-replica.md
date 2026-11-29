### Fixed: retention sweeps run on one API replica at a time

- The finding evidence, web evidence and access request retention sweeps now hold the controller lease, like the other retention sweeps. With several API replicas, each sweep ran on every replica at once and contended on the same rows. A test now fails for any new retention controller that does not hold the lease. No migration.
- Docs: server/docs/architecture/finding-evidence.md
