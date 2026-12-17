### Behaviour change: CI connections accept every branch and new projects by default

- "Protected branches and tags only" is no longer forced on. A connection
  that accepts every project of a self-managed GitLab used to be saved with
  it whatever the form sent, so merge request and feature branch pipelines
  were refused (`ref_not_protected`). The server now saves the switch as
  sent, and the setup wizard preselects "Every branch, merge requests
  included" for GitLab. A finding seen only on a feature branch still stays
  out of exposure views until a main or protected branch sees it, baselines
  still come only from the default or a protected branch, and a run still
  closes only what its own branch reported.
- On a connection that accepts every project of its GitLab, a project seen
  for the first time is accepted automatically instead of waiting in New
  repositories (`repository_pending_approval`). It is recorded as approved
  "automatically", bound to the project id it was first seen with (a later
  job of another project under the same path is refused), audited as
  `ci_trust_config.repository_auto_approved`, listed in the connection's New
  repositories tab under "Accepted automatically" with a Block button, and,
  when the connection adds its repositories to scope, added to scope as a
  repository entry (code scanning only, never a network probe; created under
  the organization's scope approval rules). Block refuses it at once and
  takes it out of scope. A project already waiting is accepted on its next
  run, bound to the ids it was first seen with. The administrators' notice
  for a new group says the project was accepted and how to block it.
- A new connection of a self-managed GitLab accepts every job its tokens
  verify for, with only the address filled in: the setup wizard and the form
  start on "Every project on this GitLab, new projects accepted
  automatically", every branch and tag. Naming groups or projects, branches,
  "Tighten: protected branches and tags only" and "Tighten: hold new projects
  until an administrator approves them" are optional tightening, off by
  default. On a shared service (gitlab.com, github.com, Bitbucket Cloud and
  the other hosted CI services) anyone can run pipelines, so the connection
  still names the organization's own group or organization, and everything
  inside it is accepted; the form and the wizard say so in one sentence.
- A job refused because its project waits for approval
  (`repository_pending_approval`), or is blocked (`repository_blocked`), now
  reads in plain words in the connection's Health tab, with the fixes
  "Approve this project" and "Approve its group" that open the decision in
  New repositories. Such a refusal reads as allowed once the project or its
  group is approved, or the connection accepts new projects. Every refusal
  code the server records has a reason and a fix in both languages (a test
  keeps it so).
- The one-click "Allow branch" or "Allow pipeline file" fix of a refused job
  now works for a project the connection would accept but has not recorded
  yet; a blocked project or group never passes.
- Unchanged: OIDC token verification, issuer pinning, the project id binding
  of every approved or accepted project, the owner pins, Block, the audit of
  every acceptance and decision, tenant isolation, fork pull requests
  refused, and "every project" refused on gitlab.com and every shared issuer.
- **Upgrade note:** new connections accept every branch and accept new
  projects. Existing connections keep the "Protected branches and tags only"
  value they have stored. An existing all-projects connection that has never
  been saved with the new switch reads as accepting new projects; the
  migration `ci_connections_upgrade` (its own entry, same release) writes
  "hold" for each connection whose administrator chose to hold new projects,
  so a saved choice is kept, and turns protected-only off where nobody ever
  chose it. To refuse unprotected
  branches: Scanning > CI/CD > the connection > Edit, switch "Tighten:
  protected branches and tags only". To hold new projects for approval: the
  same form > More rules, switch "Tighten: hold new projects until an
  administrator approves them"
  (`rules.new_repositories: hold`). The API field
  `admit_new_repositories` of `GET /ci/trust-configs/{id}/new-repositories`
  is replaced by `new_repositories` (`accept` or `hold`) and the new
  `accepted` list.
- Docs: server/docs/architecture/ci-runner-identity.md
