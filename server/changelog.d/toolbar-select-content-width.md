### Fixed: toolbar selects and menus are as wide as what they show

- The findings Group select shows the grouping after its icon: "No grouping", "CVE", "Severity" and so on. "Group by" is its accessible name ("Group by: Severity"), its tooltip and the heading of its list. It keeps the width of its widest value, so choosing a grouping moves nothing in the list header and little room is left at any value. Its list is as wide as its options (at most 280 px). The `group` URL parameter and API values are unchanged. In Vietnamese the Severity grouping reads "Mức độ".
- Credential leaks and Sensors use the same Group control, and the remediation task list and fix plan sorts show their order ("Deadline") with "Sort by" as name, tooltip and list heading.
- Select lists and menus have no fixed minimum width any more: they are as wide as their items, at least their trigger. Long select options end in an ellipsis with the full text on hover.
- The "Decide monitoring" menu is as wide as its longest hint instead of a fixed 320 px.
- Selects outside forms no longer set a fixed width (task sort, program health period, threat actor type, attack coverage source, notification filters, automation preview size, attack path target, asset group type filter).
- Docs: web/docs/ui-style-contract.md (Floating surfaces, Grouped lists, controls)
