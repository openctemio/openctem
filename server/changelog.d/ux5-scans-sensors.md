### Fixed: scan approvals, intensity words, sensor rows, install files and plural wording

- Scan approval requests: the details say the tool, the intensity (Passive, Probing, Intrusive (full), the words the scan wizard uses) and the schedule in plain words, with real singular and plural counts; the approval-rule editor and its Try it table use the same intensity words.
- The scans list offers Pause and Resume only on a scan that has a schedule.
- Sensors: a sensor with no name shows "Unnamed sensor" with the start of its key or id; an added time that is not a real date no longer reads as 56 years; the status and the fact under it no longer say "never connected" twice.
- Generated sensor install files no longer tell a tenant to edit an operator file on the API host (a test keeps it that way).
- One label, "Authentication code", for the step-up code field in all four places, and a count before a plural verb ("1 are out of scope") now uses plural forms; two tests keep both from coming back.
- Docs: none needed (in-app wording en and vi; install-file comment lines only).
