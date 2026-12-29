### Fixed: the assets list no longer invents hidden names

- Assets: the chip "N names hidden" was a difference of two totals. With more than 10,000 assets it showed the rest of them, although no name was hidden, and with fewer it counted archived assets. It now reads "Confirmed assets only", without a number; Show and Review work as before.
- Counts that stop at 10,000 read "10,000+" in the chips for provider addresses and out-of-scope assets, and in "Add all matching to group".
- An organization whose only assets are names awaiting review no longer reads "No assets in this organization yet"; the page says that names await review and links to Review.
- Docs: server/docs/architecture/asset-inventory-v2.md
