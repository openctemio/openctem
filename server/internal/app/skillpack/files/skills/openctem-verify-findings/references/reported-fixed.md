# Was the reported fix real?

Somebody said that it is fixed; nobody has checked yet. You collect the proof. A person or a retest closes it.

## Collect

- When it was reported fixed, by whom, and what was changed.
- A retest that waits or runs: the platform is on it, leave it. A finished one has an `outcome` with a `reason_code`.
- When it was last seen. Later than the report of the fix means that a scan still saw it.
- The proof for its kind: the installed version for a package, the changed lines for code, the current setting, the ports of the asset, for a web page the evidence of a scan after the fix.

The rules for a live check are the same as for a new finding.

## Decide

| Result | Evidence it needs |
|---|---|
| the fix holds | Something from after the fix shows the good state: a passed retest, a newer version, the changed code in what is delivered |
| the fix does not hold | Something from after the fix still shows the problem. A finding last seen later than the report of the fix is enough. A scan from before says nothing |
| not enough data | Only the word of the person who fixed it, or a change that is not delivered yet |

"Not seen any more" counts only if a scan of that kind worked after the fix.

A leaked secret is fixed when its owner replaced it at the service, not when the line is gone.

## Record

One comment, first line "Checked by AI: the fix holds", "Checked by AI: the fix does not hold" or "Checked by AI: not enough data", then the evidence. Give the person the link: there they close it, send it back or start a retest.
