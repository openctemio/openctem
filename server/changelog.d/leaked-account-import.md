### Fixed: importing leaked accounts no longer reopens finished work or loses facts

- **Behaviour change:** a resolved leak is reopened only by new evidence: a leak dated after it was closed, or a password not reported before. The same record read again only moves "last seen". `reactivate_resolved` is now true when a JSON import leaves it out, as it already was for CSV.
- A password that is reported but not stored, because the leak stays closed or keeps its stored facts, is named in the result and once in the history of the leak, without the password.
- **Security:** extra fields of an import (`context.extra`) are stored readable only when they are on a fixed list of harmless ones; all others are encrypted, or dropped and named in the result when the organization does not keep leaked values. Extra fields stored in clear by earlier versions are masked in every read.
- **Security:** the server log no longer holds the account of a reopened leak.
- **Behaviour change:** a CSV row that cannot be read is reported with its row number and the column to correct, instead of being skipped silently; a date that is not a date refuses the row. When no row can be read the answer is 422 with the reasons.
- The `secret_value` column of a CSV is now read, as documented; it was ignored.
- The documented values of `dedup_strategy` (`update_last_seen`, `update_all`, `create_new`) are accepted in a JSON import.
- New kinds of source: infected computer (`stealer_log`) and password list (`combolist`).
- The kind and the name of a source are returned apart (`source_type`, `source_name`), so a named source reads as its kind and name instead of "Other", and the source filter finds it.
- The import result no longer claims that an alert was sent; `reactivated_alert_sent`, `notify_reactivated` and `notify_new_critical` are deprecated.
- Docs: server/docs/api/credential-import.md, server/docs/architecture/credential-leaks.md, server/docs/deployment/encryption-key-rotation.md
