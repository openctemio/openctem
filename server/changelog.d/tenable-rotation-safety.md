### Fixed: Tenable.sc license rotation removes a batch only after its results are saved

- With rotation `purge` or `recycle`, the next batch removes the previous batch's data from Tenable.sc only once
  every result of that batch is confirmed saved (every report completed, as many reports and at least as many
  saved hosts as the connector says it sent, nothing refused). Otherwise rotation pauses with a plain reason
  and the batch's targets stay due. Before, a report that failed or expired at ingest still armed the removal.
- Resuming a paused rotation (`POST /api/v1/integrations/{id}/coverage/reactivate`) now asks for step-up. A
  resumed purge rotation never purges the paused batch; only a recycle rotation recycles on resume.
- Every removal the connector reports is audited (repository, number of addresses, batch ids; never the
  addresses).
- A "fixed" row from a rotation repository never closes a finding: source-asserted resolve drops mitigated rows
  of the connector's rotation repositories, and all of its mitigated rows while those are not known yet.
- A purge counts as done once the addresses left the rotation repository, even when Tenable.sc has not
  refreshed its license count yet; the license guard before each launch still keeps the license from being
  exceeded.
- Docs: https://docs.openctem.io/user-guide/10-settings-and-integrations/
