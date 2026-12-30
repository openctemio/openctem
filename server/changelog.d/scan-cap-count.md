### Fixed: a scan step no longer reports merged names as dropped by its limit

- When a scan step takes the results of the step before it, names and ports already covered by the website they belong to were also counted as "over the limit", with a warning in the server log. Now only results the step really could not take are counted, and ports added by name no longer hide them.
- Docs: none (a count is corrected, nothing to do or to configure)
