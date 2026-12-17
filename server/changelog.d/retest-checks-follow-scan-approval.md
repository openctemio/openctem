### Behaviour change: intrusive retest checks follow the scan approval mode

- Who approves an intrusive (T2) retest check now follows the
  organization's scan approval, as intrusive scope entries already did.
  Under Off (the default) the author approves, and so runs, their own
  check; under On the organization's scan approval rules decide (a check no
  rule catches is the author's to approve; one a rule catches needs a
  second person); under Strict a second person approves it, as before.
- Unchanged: approving still needs `scope:approve` and the re-verification
  the organization's step-up policy asks for, an approval is bound to the
  exact content and reset by any edit, saving a check never approves it,
  and an unreadable scan approval asks for a second person. Every approval
  is audited with the rule that applied (`rule = scan_approval`, the mode
  as `policy`, `second_person`, `decided_alone`, the matched rule).
- **Upgrade note:** on upgrade, organizations whose scan approval is Off
  (the default) or On with no rule catching the check no longer need a
  second person to approve an intrusive retest check: the person who wrote
  it approves it from the finding's Retest check card. Organizations on
  Strict keep the second person. To ask for a second person again, an
  owner sets Settings > Scanning > "Scan approval" to Strict, or to On with
  a rule for intrusive scans (minimum intensity "intrusive").
- Docs: server/docs/architecture/finding-retest-checks.md
