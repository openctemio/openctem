### Fixed: a stuck refresh of the findings without an asset no longer holds up the dashboards

- The dashboard change queue has a mark for the findings that have no asset. When refreshing it took too long, the platform set aside the oldest changed asset of the organization instead, on every try: the stuck mark kept its part of the queue waiting, and dashboard figures of unrelated assets were delayed. The mark that stopped is now the one set aside, and its retry processes it.
- Docs: server/docs/architecture/dashboards.md ("A stuck queue")
