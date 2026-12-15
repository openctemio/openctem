### Changed: closed pentest campaigns have their own figure, and a disabled Run says why

- Pentest > Campaigns: the first figure above the list reads "Open campaigns" (it never counted closed ones), and a new "Closed" figure shows how many campaigns are closed and opens them. A closed campaign used to leave "All campaigns" and could only be found by ticking Filters > Status > Closed.
- Attack simulation: Run on a simulation that is not active is still disabled, and now says why on hover and on keyboard focus ("Only an active simulation can be run. This one is: Draft.").
- The figures above the campaign list are Open campaigns, Testing, Reporting, Remediation and Closed. Planning is no longer a figure there (a strip holds at most five); it stays a status in the Filters panel.
- Docs: none (labels, one figure and a tooltip; the API and what each list holds are unchanged)
