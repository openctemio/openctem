### Fixed: bounded suppression expiry and caller contexts for sensor completion work

- The suppression rule expiry job reads due rules in batches of 500, ordered by expiry time and id, each batch after the last; a rule that fails to expire no longer holds back the rules behind it and is not tried twice in one run.
- Work a sensor's command completion starts in the background (scan step progression, validation evidence, retest and validation-run settlement, simulation finalisation, coverage, unresolved names) and admin audit writes now keep the request's values (request id, client address, logger fields) under their own timeout, instead of starting from an empty context.
- A test now fails on a new root context outside entry points and tests, and on a worker read without a bound.
- Docs: none (internal correctness fix; no API, setting or behaviour a user sees changes)
