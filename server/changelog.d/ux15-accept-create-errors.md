### Fixed: accepting a benchmark control suggestion and creating a second organization from the account page

- Accept on a remediation suggestion whose kind of fix cannot be stored as a remediation action (a group of benchmark control findings) answered a server error ("Something went wrong"). It now answers with a plain reason and the way on (create the task from those findings by hand); nothing is created and the suggestion stays open.
- Create an organization on the account page answered "Invalid request" for a person who already belongs to an organization: the form used the first-organization call. It now uses the ordinary create call for them, the same as Settings > Create organization; a person without an organization keeps the first-organization flow. The create-organization page reached from the organization picker had the same fault and is fixed the same way.
- Docs: none (defect fixes; the documented behaviour is unchanged)
