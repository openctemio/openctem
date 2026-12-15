### Fixed: exceptions can be created from the Exceptions page again

- The New exception form had no reason field while the API requires `reason_code`, so every create failed. The form now asks for the reason (the same picker the finding dismiss flows use: false-positive justifications for a false-positive rule, accepted-risk reasons for accepted risk and won't fix) and requires the note; a refusal of the API shows under the field it is about.
- `POST /suppressions` is now in the API contract with `name`, `description`, `suppression_type` and `reason_code` marked required, and the web types its request from the contract, so a form that leaves out a required field fails the type check.
- Docs: none (bug fix; the form now matches the documented rule)
