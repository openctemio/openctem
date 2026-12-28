### Fixed: sensitive-data rules now read the pages and scripts you watch

- Page monitoring passes each fetched page and script to the detection rules. A key, token or private key found there becomes an exposure on the asset, stored masked, once per secret and page. Closed exposures stay closed.
- After the upgrade the next fetch of every watched page can raise exposures that were not there before. Organizations that watch pages with internal host names or private addresses in them see those too.
- The Detection rules page now says what each kind of rule reads.
- Docs: server/docs/architecture/rule-packs.md
