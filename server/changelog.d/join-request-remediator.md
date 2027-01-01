### Fixed: people can join by their domain as Remediator

- Asking to join an organization by e-mail domain failed when the domain asked for approval and gave the role Remediator, and so did approving a join request as Remediator. Both work now.
- The upgrade widens one check on the join request table, without blocking writes. Going back to the previous release turns join requests that hold Remediator into Viewer.
- Docs: server/docs/architecture/user-onboarding.md
