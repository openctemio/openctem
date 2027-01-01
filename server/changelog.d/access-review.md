### Added: review who has access (API)

- Owners and administrators can start an access review of their organization:
  every member and API key with what they can do, how much they see and why a
  row needs a look. Rows are kept one by one or in batches, the finished result
  is frozen and can be downloaded as CSV (recent sign-in needed). The review
  never changes anyone's access. Migration `access_reviews`.
- Docs: server/docs/architecture/access-review.md
