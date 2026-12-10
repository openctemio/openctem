### Fixed: long names and descriptions no longer decide how tall a header or card is

- A record name in a detail sheet, on a record's own page or as a page title (an asset group's page) shows at most two lines, and a text description under a page title at most three. A longer text ends in an ellipsis, keeps the whole text as its hover title, and offers "Show more" (only when the text is really cut).
- The same clamp is used for framework card titles on Compliance, notification messages, scan cards on a phone, the asset group description (page header and sheet), scan window policy names and descriptions, the workflow name on scan cards, phone cards of people and scan profiles, the organization sign-in list on Account security, role descriptions in the role picker and the latest event on a finding's Activity card (two lines instead of one cut line).
- Template names and previews in the pentest finding template picker are clamped; previews are no longer cut mid-word after 160 characters: they end in an ellipsis on the second line.
- Docs: none (presentation of existing pages; no behaviour or API change)
