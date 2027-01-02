### Added: campaign jobs (API)

- A Test or Fix campaign can now hold jobs: work with a title, an assignee (a person or a group), a due date, a
  state, a result and a conclusion, with linked findings and a history. New routes under
  `/api/v1/campaigns/{id}`: `work-items` and `work-summary`. There are no screens for jobs yet.
- Every history line of a job records where the change came from, so a change made by an AI application is marked.
- A campaign that has jobs cannot be deleted (409); cancel it instead. Offboarding a member leaves their unfinished
  jobs without an assignee.
- Migration `20270101170231_campaign_work_items` adds new, empty tables; the API need not stop and no data changes.
- Docs: server/docs/architecture/campaigns.md
