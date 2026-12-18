### Behaviour change: high-risk automations and AI knowledge no longer wait for a second person by default

- New switch "High-risk automations and AI knowledge need a second person"
  (Settings > Approvals; `high_risk_second_approver` in the organization's
  security settings), off by default.
- Off: a high-risk automation version goes live as soon as its publisher,
  who re-verified their sign-in, publishes it (audited with its risk class),
  and the author of an AI knowledge source or document version may approve
  it (recorded as a self-approval). Before, both always waited for a second
  person (the owner excepted for AI knowledge).
- On: a second person approves first, as before. Only the owner changes the
  switch, with a recent sign-in; turning it off is audited high and tells the
  owners and administrators. The re-verification for elevated and high-risk
  automations, the prompt-injection quarantine and the secret refusal of AI
  knowledge are unchanged.
- **Upgrade note:** no migration. High-risk versions already waiting for
  approval keep waiting. To keep a second person: Settings > Approvals, turn
  on "High-risk automations and AI knowledge need a second person".
- Docs: server/docs/architecture/automations.md
