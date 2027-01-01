### Fixed: software is no longer marked gone by a page the probe never read

- An HTTP probe's list of technologies removes what is missing from it only when the probe read the page: a 2xx answer that is not a block, challenge or rate limit page. A 404, 403, 5xx, redirect, block page or a report without a status adds what it saw and removes nothing.
- Before this, such an answer marked the software as gone, and the findings built on it turned into "not seen".
- A software already marked gone this way comes back at the next scan that sees it.
- Docs: server/docs/architecture/asset-technologies.md
