### Fixed: at the asset limit, a report still updates the assets the organization already has

- One new asset over the organization's asset limit used to refuse the whole report, so its known assets were not updated and slowly looked out of date. Known assets are now always updated, new ones are stored in report order up to the room left, and the rest is refused with its findings.
- The refusal is visible: the report status names each asset with the new item error `over_limit`, and the findings on it are listed on the receipt with that reason. Such a report never counts as complete, so it closes no finding and marks no asset as gone.
- When the limit cannot be read, the report is retried instead of being refused for good.
- Docs: server/docs/architecture/limits.md, server/docs/architecture/sensor-result-binding.md
