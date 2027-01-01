### Fixed: Asset group breakdowns count every member

The group page worked out "Assets by type" and "Open findings by severity"
from the first 100 members and findings. Both are now counted by the server
over all members, within what the reader may see, and match the group's
asset and finding counts. New read: `GET /api/v1/asset-groups/{id}/breakdown`.

- Docs: none (the counts on the group page now match its lists; the API reference describes the new read)
