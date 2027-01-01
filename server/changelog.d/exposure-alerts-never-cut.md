### Fixed: exposure alerts count every exposure

- When one run reported more than 5,000 exposures at once, those past the first
  5,000 were left out of the alerts and of the daily digest count, with nothing
  saying so. All of them are now announced or counted.
- Docs: server/docs/architecture/easm.md
