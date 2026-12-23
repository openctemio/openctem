# CI: what a scan job does when the platform cannot be reached

- Status: Agreed, 23 December 2026
- Design: [RFC-077](../rfcs/RFC-077-ci-enforced-gate-and-pr-feedback.md)

## Problem

When a CI job cannot reach the platform, it passes with a warning: an outage of
the platform never stops a build. That is right for most teams. An organization
that lets nothing merge unjudged can change it only in each pipeline, with
`OPENCTEM_ON_UPLOAD_ERROR=fail`, and cannot see from the console where that is
set. It is solved when one setting in the gate policy decides it for the
organization, a business unit or one repository.

## Requirements

- **R1.** The gate policy has a setting **Fail the job when the platform cannot be
  reached**. It is off by default, for new and for existing organizations. With
  it off, every job behaves as today.
- **R2.** The setting works only where the policy blocks merges (mode
  `enforce`). In any other mode a job never fails for an outage.
- **R3.** The setting is inherited and locked like the other policy fields. One
  repository's setting never changes another's.
- **R4.** The platform tells the job at sign-in. An outage after that (while it
  uploads or asks for the verdict) fails the job with exit code 2, which already
  means that the result cannot be trusted, and a message that says it is an
  outage and who can change the setting. Findings that block keep exit code 1,
  so a pipeline can tell the two apart. The docs name the codes.
- **R5.** With the setting on, `OPENCTEM_ON_UPLOAD_ERROR=warn` in a pipeline
  does not switch it off. `fail` in a pipeline works as today, whatever the
  setting says.
- **R6.** An outage before the job has signed in keeps today's behaviour,
  because the job cannot know the setting yet. The docs say so and name
  `OPENCTEM_ON_UPLOAD_ERROR=fail` for those who need that case too; the console
  links there.
- **R7.** The job tries as long as it does today before it counts an answer as
  an outage. What counts as an outage does not change.

## Acceptance scenarios

1. **Default** (R1)
   - Given an organization that never touched the setting, in `enforce`
   - When the platform stops answering during the upload
   - Then the job passes with today's warning
2. **Turned on** (R4)
   - Given the setting is on and the mode is `enforce`
   - When the platform stops answering during the upload, or for the verdict
   - Then the job ends with exit code 2 and the outage message
3. **Not blocking** (R2)
   - Given the setting is on and the mode is `warn`
   - When the platform stops answering
   - Then the job passes with the warning
4. **One repository** (R3)
   - Given the setting is on for repository A only
   - When the platform stops answering for repository B
   - Then B's job passes with the warning
5. **Locked** (R3)
   - Given the organization turned it on and locked it
   - When someone turns it off for a repository
   - Then the change is refused with the reason the other locked fields give
6. **A pipeline says `warn`** (R5)
   - Given the setting is on in `enforce`
   - When a job runs with `OPENCTEM_ON_UPLOAD_ERROR=warn` and an outage happens
   - Then the job fails, and the message says the organization decided it
7. **No sign-in** (R6)
   - Given the setting is on
   - When the platform does not answer the sign-in
   - Then the job passes with the warning, as today
8. **Old runner, or old platform**
   - Given only one side knows the setting
   - Then the job behaves as today and nothing fails for the unknown field
9. **Fork**
   - Given a change from a fork
   - Then nothing is uploaded and the job passes, as today

## Permissions and isolation

- Who may do it: whoever may change the gate policy today, with the same
  confirmation. No new permission.
- Data scope: as the gate policy.
- Another organization: 404, as the gate policy.
- What could be abused, and what stops it: the answer at sign-in tells a job
  one yes or no about its own repository, only after its identity was verified
  and admitted. A repository's `.openctem.yml` does not carry the setting: the
  platform sees that file only when the verdict is asked for, after the sign-in.
  A repository that wants it for itself sets `OPENCTEM_ON_UPLOAD_ERROR=fail`.
  With the setting on, somebody who can make the platform unreachable could
  stop all merges: that is why it is off by default, and why an administrator
  can turn it off at once; the next job that signs in follows.
- Audit: the existing event for a changed gate policy names the field.

## Data

- Migration: one nullable or constant-default boolean on the gate policy table.
  No data changes.
- Existing data: unchanged; the setting is off.
- Size: no new query. The sign-in reads the repository's resolved policy once.

## Interface

- Console, gate policy, below the mode: **Fail the job when the platform cannot be
  reached**. Help text: "An outage of OpenCTEM then stops merges. Off: the job
  passes with a warning.", with a link to the docs, which explain the job that
  cannot sign in. Shown only when the mode blocks merges.
- API: `fail_on_outage` on the gate policy; `fail_on_outage: true` in the answer
  of `POST /api/v1/ci/oidc/exchange`, left out when it does not apply.
- Runner message: "OpenCTEM could not be reached, so this change was not judged.
  Your organization does not let unjudged changes pass. Run the job again when
  OpenCTEM answers. An administrator can change this in the gate policy."

## Out of scope

- A different meaning of "outage", longer retries, or a queue for reports.
- Failing jobs that cannot sign in, from the console.

## Open questions

| Question | Answer |
|---|---|
| May the setting be on without blocking merges? | No (R2) |
| Does the organization win over `OPENCTEM_ON_UPLOAD_ERROR=warn`? | Yes (R5) |

## Tests

| Requirement | Test |
|---|---|
| R1 | policy defaults; an existing policy reads as off |
| R2, R4 | runner: outage in upload and in the verdict, per mode |
| R3 | policy layers: inherited, locked, two repositories |
| R4 | runner: exit code 2 for an outage, 1 for findings that block |
| R5 | runner: `warn` and `fail` against the setting |
| R6 | runner: no answer at sign-in |
| Compatibility | runner without the field; platform without the field |
