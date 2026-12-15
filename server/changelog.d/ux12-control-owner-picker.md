### Changed: the owner of a compliance control is chosen from the members, or typed

- Compliance > Controls > Update status: Owner is a picker that lists the organization's members (searchable) and also takes a typed name as it is, for an owner outside the organization. It used to be a plain text field.
- Nothing stored changes: the owner is still saved as a name, and an owner already stored that is not a member's name is shown and kept until someone changes it.
- Docs: none (one form field; the API field and the stored values are unchanged)
