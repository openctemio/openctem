### Fixed: adding an indicator that already exists says so instead of creating it again

- Adding an indicator with the same type and value as an active one answers 409 "This indicator already exists." and names the existing indicator (`existing_id`), where it used to answer 201 with an id nothing stored. The first record keeps its own source and confidence. Adding a value that was switched off still switches it on again, and the answer carries the stored row.
- Docs: none (the indicator catalog has no page that described duplicate handling; the API reference is generated from the handler)
