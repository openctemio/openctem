### Fixed: a scan's sheet says "Manual" once, and readiness notes name capabilities in words

- A scan without a schedule read "Manual Manual" under its name in the scan sheet (its schedule and its state). A line of short facts under a title now says each fact once, on every sheet and card that uses it.
- New scan and workflow readiness notes named capabilities by their internal ids ("Waits for a sensor with probe.http", "optional steps are skipped until a tool for it is installed: capture.screenshot, enumerate.web_paths"). They now use the capability's name in the console language ("HTTP probe", "Screenshots").
- Docs: none (no behaviour change beyond the wording)
