### Changed: an automatic retest compares the network path

- For findings on internal addresses, an automatic retest that finds nothing is inconclusive when it took another network path than the scan that last saw the finding, or when a path is not known. A retest a person starts works as before and says so on the timeline. Organizations that never had a proxy pool see no change.
- Docs: server/docs/architecture/continuous-retest.md
