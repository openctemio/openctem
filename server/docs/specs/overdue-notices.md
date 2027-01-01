# Overdue findings in the app

Status: agreed.

A missed deadline was announced only to notification channels. An
organization with no channel heard nothing, not even inside the product.

## Rules

- **R1.** A person with `findings:read` who can see at least one finding past
  its deadline gets one in-app notice, with or without a channel. It says how
  many, never a finding title or an asset name, and links to the findings list
  filtered to missed deadlines.
- **R2.** The count follows what the person's findings list shows them: their
  data scope, the findings assigned to them, and no asset hidden from them.
  Pentest findings are left out, as are findings held, out of scope, on a
  branch only, reported fixed, or under an SLA policy with escalation off.
- **R3.** At most one notice per person and organization in 24 hours. A later
  one is sent only when more findings became overdue since the last one.
- **R4.** When a person who was told has none left, they get one more notice
  saying so.
- **R5.** A notice and what it counts stay inside one organization. A
  suspended organization and a person who may not act get nothing.
- **R6.** After the upgrade the overdue findings already there give each
  person one notice, not one each.

The SLA escalation job does this on each pass. `sla_overdue_notices` records
what each person was last told; the row is claimed before the notice is
written, so two servers do not both send it.

## Cost

A pass asks each organization one question of the partial index
`idx_findings_sla_breach_notified` and reads no other finding of an organization
in which nobody is due (everybody was told within 24 hours). Otherwise it reads
the newest announced breach once. The members who see the whole organization
share one count. A person with a data scope is counted when a breach newer than
their last notice exists, or when they were never told; otherwise they are only
asked whether any is left.

## Tests

| Test | Rules |
|------|-------|
| `TestSLABreachInAppWithoutChannel_DB` | R1, R3, R4, R6 |
| `TestSLABreachInAppRespectsDataScope_DB` | R1, R2, R5 |
| `TestSLABreachInAppLeavesOutOfScopeOut_DB` | R1, R2, R4 |
