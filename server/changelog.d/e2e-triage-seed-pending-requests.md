### Fixed: the triage mode end-to-end check no longer fails at random

- The test data for the approval queues no longer puts a waiting false positive request on the findings the triage mode check decides. Such a request made the check's own request answer 409 and left its dialog open. The check now also says so plainly if that ever happens again. Test data only; no product change.
- Docs: none (end-to-end test data only)
