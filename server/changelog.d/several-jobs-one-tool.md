### Fixed: several jobs of one pipeline with the same tool

- **What one job reports stays open, whatever the other jobs of the pipeline report.** This is for pipelines that run a tool in several jobs, for example one per rule set or folder. A finding closes when no job reports it and as many clean scans ran as when it was last reported. With one job per tool nothing changes.
- When fewer scans ran, the finding stays open. From the second pipeline on it is marked no longer reported, and its timeline says "Fewer scans of this kind ran than when it was last reported."
- **Good to know:** scans are counted, not told apart. A finding fixed right after somebody ran a finished job again by hand can stay open until a person closes it. A finding can also close while its job has not ended, if another job was repeated or added; the next report reopens it. One shared run for all jobs (`--aggregate`) avoids both.
- **Upgrade note:** no action. In a pipeline that runs one tool in several jobs, findings that used to close too early now stay open until as many clean scans ran as when they were last reported.
- Docs: server/docs/architecture/branch-only-findings.md ("Several jobs with the same tool")
