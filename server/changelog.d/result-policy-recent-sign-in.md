### Security: applying sensor results without a job asks for a recent sign-in

- An organization that asks for a recent sign-in on sensitive actions is now
  also asked when an administrator turns off "Hold results for review" or
  turns on "Keep advisory evidence" (`PUT /api/v1/sensors/result-policy`).
  Turning them back never asks. The audit entry names the rule that applied.
- Docs: server/docs/architecture/step-up-reauth.md
