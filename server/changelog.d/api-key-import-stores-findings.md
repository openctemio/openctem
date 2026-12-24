### Fixed: findings uploaded with an API key are stored

- An upload to the findings import sent with an API key created its assets but none of its new findings, and its receipt still ended as "completed" (the findings were counted as failed). New findings are stored again. A full scan of a branch sent with an API key also marks the findings it no longer reports as fixed on that branch again. The faults were only in the code of v0.36.0, which was never published as images, so no installation had them.
- Docs: none (the documented behaviour works again)
