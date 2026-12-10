### Fixed: upgrading with automation counters near 2147483647 no longer fails

- Database: the run counters of an automation (`total_runs`, `successful_runs`, `failed_runs`) are now bigint. The check that successes plus failures never exceed the total added them as integers, so a row holding values near 2147483647 made the upgrade stop with "integer out of range" instead of keeping the check NOT VALID with a notice as documented, and such a write failed with an overflow instead of the check violation. The new migration sorts before the check migrations, so a database that has not applied them yet and one that has both end with the same schema. No value changes.
- An integration test covers counters at the integer limit (rejected as a check violation, and validation keeps the check NOT VALID).
- Docs: none (internal data type; the counters keep their API shape and range)
