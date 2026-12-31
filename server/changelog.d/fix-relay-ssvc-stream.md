### Fixed: relay mode did not fetch the SSVC values

- In relay mode the server now asks the relay sensor for the SSVC file of the
  vulnerability feed. Before, the file was never requested, so the SSVC values
  stayed empty and the feed status reported that the side data was not applied.
- When one side data file is refused, the log now says that the side data was
  not fully applied and names the file. It said that KEV and EPSS were not
  applied, also when they had been.
- Docs: none (the documented behaviour now works)
