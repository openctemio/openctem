### Fixed: The audit chain check reads each page in one statement

- Verifying, classifying and rebaselining a chain read the audit rows together
  with the chain entries instead of one query per entry, so the check of a long
  chain costs one query per page.
- A read that fails now fails the check. It is no longer reported as a missing
  audit row.
- The chain of events without an organization (sign-ins, failed sign-ins) can
  be rebaselined when every break is explained. Before, a rebaseline of that
  chain was always refused.
- Docs: server/docs/architecture/audit-hash-chain.md
