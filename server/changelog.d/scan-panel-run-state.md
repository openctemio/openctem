### Fixed: the side panel of a scan shows its latest run in one place

- The header holds the scan's name, what it is and its buttons. The latest run is the first row of the overview: its state, a progress bar while it runs, when, and a link to the run. The row is as high in every state, so nothing moves when a run starts or ends.
- A run that has planned no step yet shows its state without "0%": the API leaves `last_run.progress` out until there is something to count.
- Progress bars tell a screen reader how far they are; they only said that there is a bar.
- A scan with too few finished runs for a success rate says so ("Not yet", "Shown after 3 finished runs") on its side panel and its page. "No runs" is said only of a scan that never ran, on the scan's page as well.
- The title of a side panel stands level with the buttons beside it.
- Docs: none (the layout of one panel)
