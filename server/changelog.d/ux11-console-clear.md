### Fixed: the console says which button ends the elevation, who may see approvals and why a control is off

- Console header: the button that ends an elevation reads "End elevation" (a page such as Announcements has its own "End now"), and ending it confirms "Elevation ended. You are read-only again."
- Console > Security > Approvals: a platform owner who has not elevated is offered "Elevate" on the page instead of "Only a platform owner can see approvals"; the page lists every act under the two-person rule, including resetting a user's two-factor authentication.
- Console > System > Sign-up: "Let people request access" is disabled, with the reason, while anyone who signs up creates an organization (requests are only taken when administrators create organizations). The stored choice is kept.
- Console > Organizations > Limits: the Reason field of a limit is marked required and says so, instead of only keeping Save disabled.
- The console sign-in page has a heading for screen readers.
- Docs: none (wording, labels and disabled states only; permissions and the approval rules are unchanged)
