### Behaviour change: a CTEM cycle's figures are its own

- A cycle whose scope holds no asset can no longer be activated (409
  `CYCLE_NO_ASSETS`). Before, a cycle limited to services without assets was
  activated empty and then showed the whole organization's figures as its own.
  Cycles already activated that way now say they have no assets.
- Activation takes each asset once and leaves out archived and deleted assets.
- A cycle limited to services is measured on its own assets. Risk scores and
  scope drift exist only for the organization: they are labelled so and no
  success criterion is judged on them. Stored figures are not removed.
- Docs: server/docs/architecture/scoping-overview.md (Cycle figures), also
  server/docs/architecture/program-metrics.md.
