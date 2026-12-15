### Fixed: the query bar reads conditions joined with "and" or "or" without "findings where"

- A long-form condition typed without "findings where" and joined with "and" or "or" ("severity in (critical, high) and status = new") is read as the whole condition, in the findings query bar and in New task from a filter, instead of a text search with 0 results. The query parser decides; text that is not a condition stays a text search.
- On a phone the bar's message about a wrong value wraps under the bar and can be read in full, instead of being cut to its first letter.
- Docs: none (defect fix; no documented behaviour changes)
