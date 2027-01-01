### Added: a finding shows who reported the fix, ran the retest, approved and closed it

- The "Who did what" group adds Fix reported, Retest and Approval, and the closed line names who closed the finding, or why
  the platform did. A step before the finding was last reopened is not shown. Where no record says who, it says so.
- A phone shows the latest step; the others open with a press. The retest panel says who asked for the retest.
- The API returns `fix_reported`, `retest`, `approval` and `closed` on a single finding; never for a campaign finding.
- Docs: server/docs/specs/reviewer-and-fixer.md

### Security: the finding timeline and comments no longer return e-mail addresses

- `actor_email` on timeline entries (API and live updates) and `author_email` on comments are removed. A name that is an
  address is shown as its first part. Timeline entries no longer keep the assignee's address.
- **Upgrade note:** an API client that reads these fields must use the name fields.
- Docs: server/docs/specs/reviewer-and-fixer.md
