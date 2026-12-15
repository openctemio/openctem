### Fixed: command menu, My work, home dashboard, sign-in and settings navigation defects from the UX audit

- Command menu: a finding, asset or task found by the server is selected, so Enter opens it, and "No results found." no longer shows above it.
- My work: a queue that holds more than it shows has a visible "View all N in Findings" link beside "Top 15 of N", and finding titles use the width the screen gives them instead of stopping at 520 px.
- SLA cells read "295 days overdue" and "In 3 hours" in full words (the Vietnamese text already did); the shared column is a little wider so the longest text is never cut.
- Home dashboard: tiles carried over from the earlier dashboard that have no widget now are folded into one notice with a Customize button instead of a wall of identical "not available" cards. A person who is in no team, or who cannot import, is told the real reason instead of being asked to import results.
- Sign-in and registration: Tab goes Email, Password, then "Forgot password?"; where the server cannot send email the page says who can help instead of linking to a dead end; the language and legal links and the "Show more" link are at least 36 px tall on a phone; the invitation address is read-only on the sign-up form and the Vietnamese form lists the family name first; the registration notice and the recovery codes step (buttons, file text, hints) are translated.
- Settings on a tablet (768 to 1023 px): the rail of unlabelled icons is replaced by Back, All settings and one "Settings sections" button that opens the labelled list.
- Shell: the ownership invitation notice has a Later button (hidden for the browser session); the account header logo link has a name; "?" opens the keyboard shortcuts list; the Vietnamese bell action reads "Đánh dấu đã đọc"; the notice shown to an organization owner who cannot create organizations names the platform administrator.
- A test keeps the recovery codes panel free of hard-coded text and covers each fix above.
- Docs: none (no new setting or page; texts and layout of existing screens)
