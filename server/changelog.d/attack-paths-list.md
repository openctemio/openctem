### Changed: one Attack paths page, starting with a list

- **Attack paths** replaces the two menu entries Exposure chains and Attack paths. It opens as a list of the assets the
  internet can reach that have a known exploited or critical finding, most urgent first, with the possible path to each.
- A click on an asset opens its detail: the most likely way in, the path step by step, which steps every known path uses, and
  the asset's findings. The graph of every path to an asset is one click further.
- From six assets on the list has a search and a filter, both kept in the address. When there are more assets than the list
  holds, the page says "Showing the first 100 of 240".
- `/exposure-chains` redirects to `/attack-paths`. Links to `/attack-paths?target=` and pinned pages keep working.
- Docs: server/docs/architecture/attack-paths.md

### Fixed: Attack paths no longer looks empty to a person who may only read paths

- The page asked for the right to read assets before it read anything. A person with `attack_surface:paths:read` alone saw an
  empty page; the paths they may see are now shown. A person without that right is told that they have no access.
- Docs: server/docs/architecture/attack-paths.md
