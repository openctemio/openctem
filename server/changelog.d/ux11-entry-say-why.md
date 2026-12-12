### Fixed: entry pages say up front what will not work, and remember the organization opened last

- Request access: when the installation takes sign-ups (or takes no requests at all), the page says so before anyone fills the form in, with a "Sign up" button where sign-up is open. It used to refuse only after the form was sent.
- Connect a terminal (`/oauth/device`): a code with characters no code has (for example ABCD-EFGH) is called not valid instead of "Enter the 8 characters"; a refusal names both switches that can cause it (AI assistants, terminal sign-in with a code) and links to the settings; after Allow, "Connected applications" is a link.
- Select an organization: the organization opened last in this browser is listed first, marked "opened last" and focused, so Enter opens it; a name the row cuts short shows in full on hover. Only the organization's id is kept, in the browser's local storage.
- Docs: none (entry page wording and order only; what the API accepts is unchanged)
