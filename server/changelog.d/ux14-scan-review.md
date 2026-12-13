### Fixed: the New scan review gives one verdict for targets whose scan windows never open

- Console: a target whose scan windows never open is counted as skipped (its own reason, with the fix) in "What this scan covers" instead of "Will scan 1, Skipped 0, Every target will be scanned", and the Targets row no longer says "all can be scanned" above "1 target cannot start".
- Console: a workflow scan with such a target can be saved again (Save scan, it starts once the windows allow it); the workflow preview no longer reads the trigger's window refusal as "The scan would not start as it is".
- Console: when the review already lists a target the scope refuses, the coverage box no longer repeats the server's raw refusal text above it.
- Docs: none (correctness fix of an existing page)
