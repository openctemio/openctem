### Changed: Attack surface › Review is one decision list with each decision's rows beside it

- Review uses the same work list as Assets › Needs attention: the decisions on the left (addresses behind
  your names, names outside every entry, confirmed assets not in scope, then the waiting names by the rule
  that queued them), the selected one's rows beside it. Decisions at 0 fold into one "All clear" line.
- "All waiting names" and "Not ours" (the undo list) are entries of the same list instead of a "Show all items"
  toggle and a State filter. The old links keep working: `?all=1` opens the waiting names, `?tab=rejected`
  opens Not ours, `?reason=<rule>` opens that rule's names.
- Names are a table with why each may be yours, the state and how long it waits, and the ownership decisions
  per row and in bulk from one Decide menu (Ours, Watch only, Ours on third-party infrastructure, Not ours),
  the same menu as Needs attention. Not ours asks first with the count.
- Names outside every entry are a table of suggested rules (pending names, evidence, strength, Accept or
  Reject as rule). Confirmed assets not in scope are a table: add a selection or all of them to scope after a
  dialog listing the exact entries. The addresses decision keeps its groups and "Is this network yours?".
- Below 1440 px the list is the page and a decision opens as a full view with Back.
- Docs: https://docs.openctem.io/user-guide/04-discovery/#review (openctemio/docs#361)
