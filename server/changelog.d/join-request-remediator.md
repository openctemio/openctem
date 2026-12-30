### Fixed: people can join by their domain as Remediator

- The page offered Remediator as the role for people who join by their domain and when a join request is approved, but both failed: asking to join ended in an error when the domain gave Remediator, and so did approving a request as Remediator. Both work now.
- The upgrade widens one check on the join request table. It reads the table without blocking writes.
- Docs: server/docs/architecture/user-onboarding.md
