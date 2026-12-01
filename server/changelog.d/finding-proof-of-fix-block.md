### Changed: a finding's Proof of fix is one list of ways to prove the fix, each with its state and its own actions

- The finding page, the finding drawer and the remediation task view show one Proof of fix block instead of the Verification card, the Retest panel, the Retest check block and the Tenable.sc rescan card. Its first line says what the risk tier needs in plain words ("Critical: needs a passing retest, or the checklist signed off by someone other than the resolver") and whether the fix is proven yet.
- One row per method (Retest, Covered scan, Evidence review or Rotation proof, Reachability check), each with a state in words (Available, Not available with the reason, In progress, Passed, Failed) and its own actions: Retest now, Import newer results, Add check and Details (the retest check and every retest, in a sheet) on Retest; Rescan with the Tenable.sc connector on Covered scan; Open checklist with its progress ("In progress: 2 of 3") on Evidence review; Open validation on Reachability check. The recommended method comes first and one button marks the next step.
- On a phone the rows stack and a row's other actions open from its menu (a bottom sheet when it does not fit).
- The Fix row keeps "Remediation plan" next to its title.
- Every action keeps its permission; the API and the transition engine stay the only authority (no API change).
- Docs: openctemio/docs user-guide/07-validation.md ("Proof of fix: how a finding can be verified"), how-it-works/results/retest.md; web/docs/finding-detail.md
