### Behaviour change: existing CI connections move to the accept-by-default rules where nobody chose otherwise

- Migration `ci_connections_upgrade` upgrades existing CI connections to the
  defaults of a new one, keeping every value someone chose:
  - a connection that accepts every project of its self-managed GitLab
    accepts every branch ("Protected branches and tags only" off) and
    accepts new projects automatically (`rules.new_repositories: accept`);
  - a GitLab connection that names its groups or projects accepts every
    branch; its groups and projects stay exactly as listed;
  - a value stays as stored when an audited edit of the connection
    (`ci_trust_config.updated`) changed it, apart from the protected-only
    value the server used to force when an edit switched a connection to
    every project; holding new projects stays (`new_repositories: hold`)
    where an edit changed "Accept jobs of new projects before approval" and
    left it off; a connection already saved with `new_repositories` is not
    touched; GitHub and the other providers keep protected-only as stored.
- It reads the audit log once, writes no audit entry, runs in batches of 500
  connections and is safe to run again; the API does not need to stop. Its
  down migration changes nothing: afterwards the old values cannot be told
  apart from a choice. Measured on 20,000 connections and 700,000 audit rows:
  under one second.
- **Upgrade note:** after the upgrade, untouched connections accept jobs on
  every branch and, for "every project on this GitLab" connections, new
  projects without approval (listed with a Block button in New
  repositories). To tighten again: Scanning > CI/CD > the connection > Edit,
  switch "Tighten: protected branches and tags only", and under More rules
  "Tighten: hold new projects until an administrator approves them". A form
  opened before the upgrade is refused on save (the connection changed) and
  shows the new values.
- Docs: server/docs/architecture/ci-runner-identity.md
