### Fixed: the organization picker shows the same list right after sign-in and later

- Right after sign-in the picker now lists an organization a platform administrator suspended too, last and marked as suspended (it cannot be opened), the same list "Open another organization" shows. Before, sign-in listed 4 organizations and the later picker 5.
- The list still comes from the sign-in answer for the signed-in person; choosing an organization is checked by the API as before.
- Docs: none (defect fix; no documented behaviour changes)
