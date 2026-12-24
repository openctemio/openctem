### Fixed: the asset list applies the "missing details", "missing link" and "owner not confirmed" filters from a link

- Needs attention's "Open in inventory" for Missing details, Missing link and Owner not confirmed opened the asset list with `health=` or `owner_confirmation=` in the address. The list read the filter but did not send it, so the rows, the total and the export showed every asset. The list now sends both.
- A test now checks that every filter the asset list reads from its address reaches its read.
- Docs: none (restores the documented filters of GET /assets; no wording changes)
