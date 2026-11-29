### Fixed: list headers no longer move when their data arrive

- Sensors: on first load the title row, toolbar and list moved down 44 px when the "Review them" hint line and the Zone coverage tile arrived after the rest of the header.
- Attack surface exposures: the by-type tiles reordered and moved when a category without a producer turned out to have exposures.
- Emerging threats: the feed's "Data as of" date wrapped the page description to a second line after the list was shown.
- Approval requests: the tab counts widened the tabs after they were shown.
- A list section whose header depends on its data (a tile or hint shown only when it applies) now shows as a skeleton until that data is known, then appears once in its final layout. It waits at most 3 seconds.
- Docs: none (presentation of existing pages; no API, permission or wording change)
