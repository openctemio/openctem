### Fixed: campaign page shows each action and count once

- A "..." menu left with one action is drawn as that action's button (the menu holds no single item, and the page no longer logs a development warning for it); the campaign header's export is one button.
- Campaign Findings tab: five figures (all findings, critical and high, medium, in progress, resolved) instead of six.
- Campaign Overview: every card heading uses the card title size.
- Campaign Report tab: Generate report is in the header only, and no row of zero figures sits over "No reports yet".
- Campaign Scope tab: the card heading carries the count; "Additional scope items" shows only beside linked assets or groups, and "In scope" only beside out-of-scope items; scope types read "URL", "Domain" and so on.
- Docs: none (presentation of existing pages; no behaviour, request or wording of the API changes)
- The saved-view and filter menus on the vulnerability, credential and exposure lists keep their "..." trigger when one action is left, so the list header does not change width as its items come and go.
