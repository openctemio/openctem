### Fixed: relay mode did not fetch the SSVC values

- In relay mode the server now asks the relay sensor for the SSVC file of the
  vulnerability feed. Before, the file was never requested, so the SSVC values
  stayed empty and the feed status reported that the side data was not applied.
- Docs: none (the documented behaviour now works)
