### Behaviour change: "Keep open" holds

- A finding a person kept open in "Ready to close" is no longer closed by the next scan, and it
  is not offered again after each scan. This ends when a scan finds it again, when a person
  closes it, or with "Stop keeping open" on the finding.
- The finding shows who kept it open, when and why. The default branch counts it as open.
- Taking an asset out of scope and retiring a source or a pipeline still close such findings;
  the confirmation says how many were kept open by a person.
- **Upgrade note:** open findings that were kept open before and not seen since are kept open
  from now on. Findings that were closed in spite of it are not changed. Not covered yet: a
  finding reopened with "Reopen: not fixed" can still be closed again by a later scan, and
  approving a suppression rule can close findings a person kept open without saying how many.
  A script using an API key that may verify findings can still close one, like the person it
  acts for.
- Docs: server/docs/architecture/finding-verification-plan.md
