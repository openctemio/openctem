### Fixed: long names no longer paint over table columns; one toast for server errors

- A long value in the first column of a list (a cycle, business service or scheduled report name) is cut with an ellipsis at the column's edge, with the full text on hover, instead of running over the columns after it.
- When the server fails several reads on one page, one "Server error" toast is shown and replaced, instead of one per failed read and retry covering the page; each panel keeps its own error with Retry.
- Headline numbers above a list that could not be loaded (Attack simulation, Control testing, Sensors) show "—" with the reason instead of zeros.
- The error text for a server failure says the server ran into a problem instead of "did not answer".
- Docs: none (display fixes; no setting or workflow changes)
