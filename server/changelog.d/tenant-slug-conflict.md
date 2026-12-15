### Behaviour change: a taken organization URL answers 409 with its own code

- Creating an organization, renaming its URL in the organization settings and creating the first organization at sign-up now answer 409 with the code ORGANIZATION_URL_NOT_AVAILABLE when the URL is taken or reserved, instead of a 400 validation error. The answer still names no URL and no organization.
- The console shows "This URL is not available. Choose another one." (en and vi) on the URL field of the create-organization form and of the organization settings.
- API clients that matched the 400 status for a taken URL should match 409 or the code.
- Docs: server/docs/architecture/user-onboarding.md
