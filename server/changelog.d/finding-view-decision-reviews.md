### Fixed: the finding page reads "Needs a second look" with its view

- The finding page sent two extra requests on every open (`decision-reviews/` and its redirect). The open review flags now come with `GET /api/v1/findings/{id}/view`, under one URL without a trailing slash, with the same permission and data-scope checks as the route. No new route and no migration.
- Docs: server/docs/architecture/page-views.md
