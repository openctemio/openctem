### Fixed: priorities and SLA deadlines stay behind on assets with thousands of findings

- On an asset with more than 500 open findings, one run could skip some of them, because the run itself changes the order it read them in. Those findings kept their old priority and deadline until a later run. Every open finding is now updated in one run.
- When the background job that updates finding priorities ran out of time, it put every asset of the run back in the queue, also the finished ones, and could repeat the same work without end. Now only unfinished assets go back, with their place in the queue and the change that caused the update.
- One run may take up to a minute instead of 10 seconds, so an asset with many findings can finish. Organizations take turns inside a run.
- The notification about a change of priority rules counts each changed finding once, and waits for the assets that are not finished.
- Docs: server/docs/architecture/scoring-versions.md
