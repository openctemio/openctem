### Fixed: signing in through an organization's Microsoft, Okta or Google sign-in opens the organization

- After the sign-in the page stayed on "Loading...", or showed the account page where "Open" did nothing. The person now lands in the organization they signed in to, or on the page they came from.
- A person of several organizations goes to the one whose sign-in they used, without choosing again.
- A browser that is still stuck from v0.37.0 opens the organization on the next page load, without signing out.
- Docs: none (the sign-in now does what its documentation describes)
