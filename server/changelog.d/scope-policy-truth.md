### Fixed: scope settings and the scope check say what is really in force

- Settings > Scope policy no longer shows a chosen approval count while scope changes apply at once. Outside Strict scan approval the row reads "Applies at once" with a link to Scan approval, and "Approvals a widening needs" reads "None: changes apply at once". Under Strict the count is offered as before.
- The scope check no longer calls a target in neither list "Not in scope" or "Refused". It reads "Not decided" with what the organization's setting gives it: light checks only (the default), watched only, or full checks.
- Texts that said a seed or a verified domain lets a scan run now say what the server does: only an active scope entry does. A verified domain is proof of control, never a grant.
- Docs: https://docs.openctem.io/scanning/scope/
