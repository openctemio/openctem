### Added: Needs attention counts come from one request, GET /api/v1/assets/attention/summary

- `GET /api/v1/assets/attention/summary` returns the count of every Needs attention reason in one read: validate
  primary, decide monitoring, not scanned in 30 days, no owner, criticality not set, relationships to review and
  possible duplicates, each as `{count, capped}`. It needs `assets:read`, like the asset list.
- Each asset figure is the `total` GET /assets returns for the reason's own filter, for the same reader: the same
  filter, tenant and data scope compiled by the list's own code, exact up to 10,000 and capped there. Relationships
  and duplicates count only pairs and reviews whose assets the reader can see; `relationships` is left out while
  the relationships module is off.
- The Needs attention tab's number, the "N reasons need work" line and the reasons list read this one request
  instead of seven (five asset lists, the suggestion count and the duplicate reviews), so Assets and Needs
  attention send six requests fewer and their request budgets go back to what they were.
- Docs: server/docs/architecture/asset-inventory-v2.md ("Needs attention", the counts)
