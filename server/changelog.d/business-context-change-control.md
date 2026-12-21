### Security: changes to business unit and service criticality are controlled and audited

- Changing the criticality of a business unit or service, a unit's parent, or the assets linked to either, and deleting a service, now also need the priority rules permission (owners, administrators and the program lead role). Members still create units and services and edit their names, descriptions and owners.
- Lowering a criticality asks for a reason.
- Every create, edit and asset link or unlink of a business unit or service is in the audit log with the values before and after; a lowered criticality is recorded at High severity with its reason.
- The console locks criticality and parent for people without the permission, asks for the reason when a value goes down, and hides the asset link actions.
- Docs: server/docs/architecture/security-overview.md (Business units and services)
