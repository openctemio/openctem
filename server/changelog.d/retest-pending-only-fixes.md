### Changed: Pending in the retest queue lists only fixes that wait for a retest

- A finding whose retest failed goes back to its owners (in progress) and leaves Pending. When its next fix is applied it comes back. It can still be sent for a retest from its panel.
- The "Pentest retests due" number on the validation overview uses the same list, so both numbers are the same. After the update the number can be lower than before, because findings still being fixed are no longer counted.
- Docs: none (labels only)
