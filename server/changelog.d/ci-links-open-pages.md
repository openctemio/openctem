### Fixed: links in alerts open the right page

- Alerts about refused CI jobs led to a page that does not exist. They now open the list of refused jobs. Alerts about one CI pipeline, about lost coverage, a loosened gate, a break-glass and a trust configuration open the place they are about.
- Alerts about an exposure led to a page that does not exist. They now open that exposure over the list (`/exposures?exposure=<id>`). Links in alerts you already have work too.
- The notices about a loosened closing mode, about findings closed because their asset is gone, and about wider AI limits, and the sensor link in the dashboard's intake widget, open the right page as well.
- The text of a refusal says when a role your organization made can lack a permission that members have, instead of "every built-in role has it".
- Docs: server/docs/architecture/notification-system.md
