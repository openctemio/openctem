### Fixed: workflow canvases stay readable

- Scan workflow pages, the scan workflow step graph, the automations visual builder and the graph canvases (attack paths, asset relationships) no longer shrink a large graph until its text is a few pixels high. Fitting the view stops at the zoom where node text is 12 px or more; a larger graph opens from its start and is panned. Zoom out still goes smaller when the person asks for it.
- A read-only scan workflow shows each step's key, tool, timeout and description as plain text with labels, instead of inputs that look editable.
- Labels on the connections between steps are drawn at the 12 px text size and are no longer cut; columns of steps saved too close together are opened up on screen so a label fits between them.
- The step timeout shows one value: the duration ("1h"); the seconds appear only while the field is being edited, with their unit.
- Docs: none (presentation of existing pages; no behaviour or API change)
