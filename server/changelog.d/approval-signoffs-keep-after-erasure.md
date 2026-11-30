### Changed: sign-offs stay when the person who gave them is erased

- Erasing an account no longer removes the sign-offs it gave on approval requests. The sign-off stays as a record of a former member, and the number of sign-offs on a request does not change. Migration `approval_signoffs_keep_after_erasure` makes `approval_signoffs.user_id` nullable and changes its key from delete-with-the-user to clear-the-user; no row is rewritten. A former member cannot be checked for eligibility again, so a request still waiting for a further sign-off does not count that sign-off toward eligibility, as before.
- Docs: none (internal record keeping; no screen shows who signed)
