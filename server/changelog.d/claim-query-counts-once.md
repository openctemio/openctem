### Fixed: the sensor job poll computes lane use and run counts once

- The organization poll recomputed the sensor's last-hour lane use and each run's held count once per pending command, so a poll took seconds on a deep queue and grew with the sensor's recent history. Both are now computed once per poll; the order, fairness, tenant and sensor filters and the claim itself are unchanged.
- Docs: server/docs/architecture/job-dispatch.md
