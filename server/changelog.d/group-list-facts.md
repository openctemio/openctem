### Changed: Asset groups count open findings the way the dashboards do

- Asset groups: the list opens faster with many assets. Its open findings come from the figures the dashboards use, so the number can differ slightly from before: compliance results and findings of assets marked out of scope are not counted, and findings linked as the same issue count once.
- Asset groups: when the finding counts are more than two minutes behind, the page says when they were counted.
- API: `GET /asset-groups/stats` has a new optional field, `findings_as_of`.
- Docs: server/docs/architecture/asset-group-recalculation.md
