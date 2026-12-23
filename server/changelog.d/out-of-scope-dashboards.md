### Behaviour change: dashboards leave out-of-scope findings out and say how many there are

- Findings whose asset is out of scope are no longer counted in dashboards, the executive summary, program and cycle metrics, exploitation and validation figures, or new daily risk snapshots. Each dashboard and the executive summary print one line instead: "Out of scope: 28 open findings (3 critical)", linking to them.
- A finding that went away without a fix (its asset or source is gone, it left the scope, it was reclassified) is no longer counted as fixed in dashboard figures, time to fix or the fixed trend. The fixed count and the closure figures can therefore be lower after the upgrade, although no finding changed.
- API: `out_of_scope` on dashboard data, `out_of_scope_open` and `out_of_scope_critical` on the executive summary.
- **Upgrade note:** migration `dashboard_facts_out_of_scope` changes how the precomputed dashboard facts are counted and asks for a rebuild, which runs in the background. The fixed count and the closure figures drop where findings had been closed without a fix. Stored risk snapshots keep their values, so a trend line may step on the day of the upgrade.
- Docs: server/docs/architecture/dashboards.md
