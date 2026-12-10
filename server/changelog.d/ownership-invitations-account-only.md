### Fixed: the first owner of a new install can open the ownership invitation

- A person invited to own an organization, who has an account but no organization yet, was sent from the ownership-invitations page to their organizations list, so the invitation could not be accepted. The page now opens for a session that has no organization; account settings and invitations stay reachable the same way.
- A test now walks every page outside the organization area and fails when a page meant for a person without an organization is missing from the proxy's list.
- Docs: none (the page and the API's own allow-list for these routes were already documented in architecture/organization-ownership-invitations.md; only the web proxy's list changes)
