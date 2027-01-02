### Fixed: the attack surface figures and the lists behind them count the same things

- The overview now counts every exposure type the platform produces, including
  web interfaces, exposed APIs, risky services, missing headers,
  misconfigurations and leaked credentials. Numbers can rise after the upgrade
  without anything new being found.
- Every figure on the overview counts attributed assets only. Open exposures on
  assets still waiting for review are shown apart, as "N more exposures on
  assets waiting for review", with a link to the review queue. The change feed
  and the weekly digest follow the same rule.
- The links on the overview and on the external assets page open the list with
  the same filter as the figure. The exposures list API gains `on_surface=true`.
- A host that was gone and answers again is reported as "Came back"
  (`host_returned`), no longer as a new host. A saved filter on `host_added` no
  longer includes returned hosts.
- The date of the oldest asset waiting for review no longer counts assets that
  are not in the queue.
- Docs: docs/architecture/exposure-taxonomy.md#what-the-attack-surface-counts in server/
