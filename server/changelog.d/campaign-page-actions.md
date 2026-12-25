### Fixed: a Test campaign's page again lets people sign off, cancel and rename

- Report tab: the completion sign-off is back, with who signed, Sign off, Withdraw and Change policy for the people allowed to use them. Nobody could give a sign-off in the console before, so a campaign that needed one could be delivered only by an administrator with a reason.
- More menu: Cancel campaign (while it is being planned or tested, after a confirmation) and Edit name and client. Who may do either is unchanged.
- The header says your role on the campaign and when it takes no new findings. An open campaign after its end date says so. The end date itself no longer counts as late, and a canceled or closed campaign is never late.
- Findings tab: a campaign with more than 100 findings shows all of them, page by page, and filters and search cover the whole campaign. Before, the tab stopped at the first 100 without saying so. Above 100 findings the columns do not sort; the order is critical first, then newest.
- The search box of the Findings tab names what it searches, the title and the description. It named CWE and CVE before, but found them only when the title or description held them.
- Campaign dates read as the same day in every time zone. West of UTC they were a day early.
- Campaign list: a campaign without findings says "No findings yet" instead of "Not shown to you", which now means only that a client may not see the progress.
- Docs: server/docs/architecture/pentest-campaign-completion.md
