### Fixed: the web console no longer tries to write into its own program files

- The tab icon and the app manifest follow the brand and are made again about
  once a minute. The web server then tried to save them beside its own code,
  which is read-only, and logged "Failed to update prerender cache" each time.
  They now stay in memory. Nothing changes for users, and the program files
  stay read-only. The same holds for the platform console.
- Docs: none (nothing changes for users, nothing to configure)
