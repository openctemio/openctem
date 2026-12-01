### Changed: asset lists and readers apply the data scope and program visibility everywhere

- The certificate panel on the attribution page, `POST /api/v1/assets/bulk/sync`, the risk explanation, asset-group membership history, the source precedence preview, the assignment rule test, the scope join counts and finding comment reactions now apply the caller's data scope in full, administrators and full-data roles included. An asset id the caller may not see answers 404.
- Automatic asset merges (canonical names, repository identity) hold a pair of assets whose private program visibility differs and raise a duplicate review (`program_scope`) for a person to decide. The merge log records the programs involved (migration `20261130095346`) and shows a merged asset only to people who can see it.
- `GET /api/v1/me/assets` is paged (`page`, `per_page` up to 500, `has_more`); `count` is the size of the page.
- Docs: server/docs/architecture/authorization-matrix.md (Data scope, private program assets)
