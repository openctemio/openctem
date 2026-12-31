### Fixed: the check before an upgrade asks a database only for the tables it has

- Before an upgrade counted how the new priority model changes your findings, it read tables that an older database does not have yet. The upgrade went on, but the database wrote error lines to its log. The check now asks first which tables exist, and says that there is nothing to check beforehand when one is missing. When the tables exist but cannot be read, it still says that the count failed.
- Docs: server/docs/architecture/scoring-versions.md
