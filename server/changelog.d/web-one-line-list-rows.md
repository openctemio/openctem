### Fixed: Roles, Audit log and Scan profiles rows are one line

- Roles: the description sits after the role name and its System mark on the same line, as a muted note that is cut first (full text on hover). The Risk cell shows the risk badge, then what the role allows, on one line.
- Scan profiles: the description sits after the profile name and its marks on one line, instead of a second line under the name.
- Audit log: the Time cell shows the relative time on one line, with the exact date and time on hover and in the entry's sheet. The Resource cell shows the resource and then its type on one line.
- A new shared cell, `CellNameLine`, holds a name, its marks and a muted note on one line. The note only takes the room the name leaves, so it is cut before the name.
- Docs: web/docs/ui-style-contract.md
