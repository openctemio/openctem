# Tests that skip themselves

- Status: Agreed

- **R1.** A test whose precondition is missing skips on a developer's machine and fails in CI (`testneed.Skipf`; for a
  database `testdb.Skipf`, which fails where CI provides one).
- **R2.** In every CI job that provides PostgreSQL and Redis, a skipped test that is not named, with its reason, in
  `.github/test-skips.txt` fails the job.
- **R3.** The list only gets shorter: a pull request that makes it longer fails, and so does a listed test that ran.
- **R4.** Tests only: no change to the product, its data or its API.

## Tests

| Requirement | Test |
|---|---|
| R1 | `TestSkipf` (`server/internal/testneed`) |
| R2 | `check_test_skips_test.py`: any other skip, a skipped subtest |
| R3 | `check_test_skips_test.py`: a named test that ran; step `Skipped tests` of Repository Security |
| R4 | no product file changes |
