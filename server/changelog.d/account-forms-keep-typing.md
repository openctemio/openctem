### Fixed: account forms keep the cursor while they wait

- Create account, Forgot password, Set password and the platform console's sign-in no longer close their fields while an answer is awaited. The cursor and the typed text stay when the request is refused, and pressing Enter again sends nothing twice.
- What you type, or a password manager fills in, before the page has finished loading stays in the fields and is sent. Before, the page cleared it. This also holds for Sign in and Request access.
- Pressing Enter before the page has finished loading no longer reloads it and empties the fields.
- Docs: none (the steps are the same)
