# OpenCTEM Engineering Documentation

Documentation for people who develop OpenCTEM. To install, configure, operate
or use OpenCTEM, see [docs.openctem.io](https://docs.openctem.io)
([install](https://docs.openctem.io/install/),
[configuration](https://docs.openctem.io/configuration/),
[operations](https://docs.openctem.io/operations/)).

## Start here

- [Getting started (development)](getting-started.md)
- [Development setup](development/setup.md)
- [Repositories and how the platform fits together](development/repositories.md)
- [Architecture overview](architecture/overview.md)
- [Glossary](glossary.md): one name per concept, for every layer
- [Feature specs](specs/README.md): what a feature must do, agreed before the code
- [RFCs](rfcs/README.md): design documents and decisions
- [User guide](https://docs.openctem.io/user-guide/): the product from a user's point of view
- Web console: [`web/docs/`](../../web/docs/README.md)

## Development

- [Setup](development/setup.md), [coding style](development/coding-style.md), [testing](development/testing.md), [logging](development/logging.md)
- [Migrations](development/migrations.md)
- [CI/CD and releases](development/ci-cd.md), [docs snippets of a release](development/docs-snippets.md), [versioning and releases](architecture/versioning-and-releases.md), [version check](architecture/version-check.md), [versions manifest](architecture/versions-manifest.md), [sensor compatibility](architecture/sensor-compatibility.md), [signing keys](architecture/signing-keys.md), [keys and trust (installation key inventory)](architecture/keys-and-trust.md)
- [Pre-commit and security tooling](development/pre-commit-security.md)
- [Asset type registry](development/asset-type-registry.md), [relationship types](development/relationship-types.md)
- [The first-day path of the docs as a test and a release gate](development/docs-path-e2e.md)
- [Makefile reference](MAKEFILE.md), [Swagger annotations](SWAGGER_GUIDE.md)

## API

- [REST API overview](api/README.md) and [reference notes](api/endpoints.md) (the spec is served at `/openapi.yaml`; see the reference notes for who can read it in production)
- [API conventions](architecture/api-conventions.md), [dashboard metrics](architecture/dashboard-metrics.md), [list query contract](architecture/list-query-contract.md), [saved views](architecture/saved-views.md), [findings bulk by filter](architecture/findings-bulk-by-filter.md), [findings triage mode](architecture/findings-triage-mode.md), [My Work](architecture/my-work.md), [operations](architecture/operations.md), [custom query language](architecture/query-language.md), [finding practices](architecture/finding-practices.md), [held findings](architecture/held-findings.md), [compliance checks](architecture/compliance-checks.md), [page views and request budgets](architecture/page-views.md), [console API: screens and their data](architecture/console-api-screens.md), [console API examples](architecture/console-api-examples.md)
- [Work rights](architecture/work-rights.md): how work that outlives its request reads its author's rights again before each step
- [Tenant API keys](architecture/api-keys.md), [MCP server](architecture/mcp-server.md), [what its read tools send](architecture/mcp-tools/reads.md), [attack paths](architecture/attack-paths.md), [MCP authorization (OAuth 2.1)](architecture/mcp-authorization.md), [error responses a person reads](architecture/error-responses.md)
- [Credential import](api/credential-import.md), [suppressions](api/suppressions.md)

## Architecture

**Foundations**
- [Overview](architecture/overview.md), [OpenCTEM as one machine](architecture/system-overview.md) (organ map and eight flow diagrams, shipped and planned), [clean architecture](architecture/clean-arch.md), [project structure](architecture/project-structure.md)
- [Dashboards: organization and personal](architecture/dashboards.md), [module coupling](architecture/module-coupling-and-decoupling.md), [limits and feature denies](architecture/limits.md), [extensions, extension points and grants](development/extensions.md), [idle-organization policy](architecture/idle-workspaces.md), [organization suspension and account block](architecture/organization-suspension.md) ([runbook](operations/suspension.md)), [organization deletion grace](architecture/organization-deletion.md), [ownership invitations for an organization created for an existing account](architecture/organization-ownership-invitations.md), [account space for a person with no organization](architecture/tenantless-account-space.md)
- [Suggested rules](architecture/rule-suggestions.md): every Add rule form offers ready rules from templates and the organization's data, one click to fill the form
- [Organization settings](architecture/organization-settings.md), [trusted organizations](architecture/trusted-organizations.md), [product brand](architecture/brand.md), [third-party notices](architecture/third-party-notices.md), [database notes](architecture/database-notes.md), [row-level security rollout](architecture/rls-rollout.md), [modules](architecture/modules.md), [platform settings in the admin console](architecture/platform-settings.md), [sidebar pins](architecture/sidebar-pins.md), [system actors](architecture/system-actors.md)
- Decisions: [ADR-001 standard net/http](architecture/decisions/001-use-stdlib-http.md), [ADR-002 protocols](architecture/decisions/002-multi-protocol.md), [ADR-003 connectors](architecture/decisions/003-connector-pattern.md), [ADR-004 finding provenance](architecture/decisions/004-finding-provenance.md)

**Identity and access**
- [Authorization matrix](architecture/authorization-matrix.md) (the canonical authorization model), [access control rules](architecture/access-control-rules.md), [generated authorization reference](architecture/authorization-reference.md)
- [User onboarding](architecture/user-onboarding.md), [sign-up feed and burst alerts](architecture/signup-activity.md), [two-factor authentication](architecture/user-two-factor-authentication.md), [platform two-factor floor](architecture/two-factor-floor.md), [step-up re-authentication](architecture/step-up-reauth.md), [session refresh and the rotation grace](architecture/session-refresh.md), [linking Google, GitHub and Microsoft sign-in](architecture/social-login-linking.md)
- [SSO authentication](architecture/sso-authentication.md), [multi-tenant Entra ID model](architecture/multi-tenant-entraid-model.md), [SAML SSO](architecture/saml-sso.md), [SCIM provisioning](architecture/scim-provisioning.md)
- [Platform console](architecture/platform-console.md) (its own service, site and plane), [Audit hash chain](architecture/audit-hash-chain.md), [Security overview and audit log export](architecture/security-overview.md), [Outbound requests](architecture/outbound-requests.md), [platform permission reference](architecture/platform-permissions.md)

**Assets and scope**
- [Asset inventory v2](architecture/asset-inventory-v2.md), [inventory health](architecture/inventory-health.md), [owner confirmation](architecture/owner-confirmation.md), [personal email](architecture/personal-email.md), [asset schema](architecture/asset-schema.md), [asset properties schema](asset-properties-schema.md)
- [Asset identity resolution](architecture/asset-identity-resolution.md), [IP/hostname correlation](architecture/asset-ip-hostname-correlation.md), [deduplication](architecture/deduplication.md), [source priority](architecture/asset-source-priority.md), [attribute reconciliation](architecture/asset-attribute-reconciliation.md), [freshness and automatic enrichment](architecture/asset-freshness.md), [when an asset was last scanned](architecture/asset-last-scan.md), [asset technologies](architecture/asset-technologies.md), [software components](architecture/software-components.md), [software version history](architecture/software-version-history.md)
- [Asset ownership](architecture/asset-ownership.md), [asset deletion](architecture/asset-deletion.md), [asset group recalculation](architecture/asset-group-recalculation.md), [smart asset groups](architecture/smart-asset-groups.md), [asset selection](architecture/asset-selection.md), [criticality propagation](architecture/criticality-propagation.md), [asset risk score](architecture/asset-risk-score.md), [scoring versions](architecture/scoring-versions.md), [finding severity override](architecture/finding-severity-override.md), [SLA clock and escalation](architecture/sla-escalation.md), [finding verification plan](architecture/finding-verification-plan.md), [asset risk governance](architecture/asset-risk-governance.md)
- [Data provenance](architecture/data-sources.md), [component relationships](architecture/component-relationship-best-practices.md), [web surface](architecture/web-surface.md), [web content pipeline](architecture/web-content-pipeline.md), [web path discovery](architecture/web-discovery.md)
- [Scoping overview](architecture/scoping-overview.md), [active-probe gate](architecture/active-probe-gate.md), [replacing a scope entry's pattern](architecture/scope-entry-replace.md), [out of scope as a stored state](architecture/out-of-scope.md), [scope entries on provider shared addresses](architecture/provider-shared-addresses.md)
- [EASM](architecture/easm.md), [exposure taxonomy and monitoring state](architecture/exposure-taxonomy.md), [EASM DNS checks](architecture/easm-dns-checks.md), [domain registration expiry](architecture/easm-domain-expiry.md), [certificate transparency monitoring](architecture/certificate-transparency-monitoring.md), [change detection](architecture/change-detection.md)
- [Provider shared addresses: the one-time move](architecture/provider-address-move.md) ([runbook](operations/provider-address-move.md))

**Sensors and scanning**
- [Sensor and platform workflow](architecture/sensor-platform-workflow.md) (the end-to-end flow and its failure paths), [sensors](architecture/sensors.md), [sensor identity](architecture/agent-identity.md), [sensor pairing](architecture/sensor-pairing.md), [sensor readiness](architecture/sensor-readiness.md), [sensor ↔ platform trust](architecture/sensor-platform-trust.md), [signed jobs](architecture/job-signing.md), [result binding](architecture/sensor-result-binding.md), [sensor relay](architecture/sensor-relay.md), [external attack-surface sync](architecture/external-asm-sync.md), [AI analyze contract](architecture/ai-analyze-contract.md), [AI harness](architecture/ai-harness.md), [sensor transport v3](architecture/sensor-transport-v3.md), [sensor proxies](architecture/sensor-proxies.md), [task secrets](architecture/task-secrets.md), [scan identification markers](architecture/scan-identification.md), [scan run log](architecture/scan-run-log.md)
- [Scan lifecycle](architecture/scan-lifecycle.md), [scan orchestration](architecture/scan-orchestration.md), [scan stages](architecture/scan-stages.md), [scan zones](architecture/scan-zones.md), [placement](architecture/placement.md), [job dispatch](architecture/job-dispatch.md), [scan naming](architecture/scan-naming.md)
- [Scan targets](architecture/scan-targets.md), [scan ownership](architecture/scan-ownership.md), [managed scans](architecture/managed-scans.md), [scan approval](architecture/scan-approval.md), [scan intensity](architecture/scan-intensity.md), [scan windows](architecture/scan-windows.md), [asset coverage](architecture/asset-coverage.md), [asset liveness](architecture/asset-liveness.md), [code scanning](architecture/code-scanning.md)
- [Tool contract](architecture/tool-contract.md), [tool availability](architecture/tool-availability.md), [secret scanning](architecture/secret-scanning.md), [credential leaks](architecture/credential-leaks.md)
- [Content packs](architecture/content-packs.md), [content catalog](architecture/content-catalog.md): signed content packages, offline import, installs and revocation. [Wordlists](architecture/wordlists.md): the first-party packs. [Feed transfer](architecture/feed-transfer.md).
- [Detection rules](architecture/rule-packs.md): web fingerprint and sensitive-information rules, built-in packs, organization rules, masked secret exposures
- [Rule sources](architecture/content-sources.md): git repositories the platform syncs rules from, snapshots, promotion and rollback
- [Rule sources](architecture/rule-sources.md): a scan runs the platform's rules, the organization's templates, or both in one run
- [Platform contracts](architecture/platform-contracts.md): the platform depends on contracts only, never on a sensor or the SDK
- [CI runner identity and gate](architecture/ci-runner-identity.md), [shift-left CI scanning](architecture/shift-left-ci-scanning.md), [branch-only findings](architecture/branch-only-findings.md), [CI gate re-judge after a decision](architecture/ci-gate-rejudge.md)
- [Scan coverage (Tenable)](architecture/scan-coverage.md), [Tenable.sc connector](architecture/tenable-sc-connector.md)
- [Connector framework and run modes](architecture/connector-framework.md): sensor-run pull, platform request/response and push-in connectors, the shared kit, matching and precedence, signed connector packs

**Findings and prioritization**
- [Vulnerability model](architecture/vulnerability-model.md), [vulnerability page](architecture/vulnerability-page.md), [emerging-threat alerts](architecture/emerging-threat-alerts.md), [finding import](architecture/finding-import.md), [import and run receipts](architecture/ingest-receipts.md), [finding sightings (who reported a finding)](architecture/finding-sightings.md), [finding source records (what each source reported)](architecture/finding-source-records.md), [exploration: how we found this, leads and next steps](architecture/exploration.md), [import mappings](architecture/import-mappings.md), [bug-bounty and disclosure reports](architecture/bounty-reports.md), [finding source interop](architecture/finding-source-interop.md), [finding evidence](architecture/finding-evidence.md), [finding lifecycles (sub-statuses and schemes)](architecture/finding-lifecycles.md), [file storage](architecture/file-storage.md), [authorization letters](architecture/authorization-letters.md), [`not_observed` status](architecture/finding-status-not-observed.md), [finding write concurrency (row_version)](architecture/finding-row-version.md)
- [Vulnerability matching](architecture/vulnerability-matching.md), [finding status lifecycle](architecture/finding-status-lifecycle.md), [finding closure](architecture/finding-closure.md), [suppression rules](architecture/suppression-rules.md), [cross-rule correlation](architecture/finding-correlation.md), [finding title and target](architecture/finding-display-title.md), [append-only comments](architecture/finding-comments.md), [informational findings in the work views](architecture/findings-work-views.md), [participants and watchers](architecture/participants-and-watchers.md), [bug-bounty programs](architecture/bounty-programs.md)
- [Global catalog trust](architecture/global-catalog-trust.md), [priority explainability](architecture/priority-explainability.md), [CTEM-ID mapping](architecture/ctem-id-mapping.md), [AI triage](architecture/ai-triage.md), [AI agents that organizations build](architecture/ai-custom-agents.md), [Intelligence feeds status](architecture/intelligence-feeds.md), [AI agents](architecture/ai-analysis.md), [the label on what agents do](architecture/via-label.md), [AI use cases](architecture/ai-use-cases.md), [changes AI agents make without a person](architecture/ai-autonomy.md), [AI context masking](architecture/ai-context-masking.md), [knowledge for AI agents](architecture/ai-knowledge.md), [in-product assistant](architecture/ai-assistant.md)
- [Validation engine](architecture/validation-engine.md), [continuous retest](architecture/continuous-retest.md), [finding retest checks](architecture/finding-retest-checks.md), [retest strategy by provenance](architecture/finding-retest-strategy.md)

**Mobilization, automation and reporting**
- [Remediation tasks](architecture/remediation-tasks.md), [remediation campaigns](architecture/remediation-campaigns.md), [campaign Jira sync](architecture/remediation-campaign-jira-sync.md), [ticketing (Jira)](architecture/ticketing-integration.md), [ticket create policy](architecture/ticket-create-policy.md), [ticket routing](architecture/ticket-routing.md), [GitHub Issues ticketing](architecture/github-issue-ticketing.md), [ticket field and status mapping](architecture/ticket-field-mapping.md)
- [Automations](architecture/automations.md), [notification system](architecture/notification-system.md), [durable jobs](architecture/durable-jobs.md), [SIEM ingest](architecture/siem-ingest.md)
- [Dashboards: fact layer](architecture/dashboards.md), [CTEM program metrics](architecture/program-metrics.md), [CTEM definition of done](architecture/ctem-dod-checklist.md), [report PDF export](architecture/report-pdf-export.md), [pentest report templates](architecture/pentest-report-templates.md), [pentest remediation and retest](architecture/pentest-remediation.md), [pentest campaign phases, delivery and sign-off](architecture/pentest-campaign-completion.md), [pentest campaign profile](architecture/pentest-campaign-profile.md), [pentest methodology checklists](architecture/pentest-checklists.md)
- [API ↔ CTIS decoupling](architecture/api-ctis-decoupling.md)
- [CTIS 2.0 receiver](architecture/ctis-receiver.md)

## How-to (integrations and features)

- [Pair a sensor](how-to/pair-a-sensor.md), [fix a sensor's setup checklist](how-to/fix-sensor-setup-checklist.md), [sensors behind a private CA](how-to/sensors-behind-a-private-ca.md)
- [Connect CI pipelines](how-to/connect-ci-pipelines.md), [GitLab CI](how-to/gitlab-ci.md), [post the CI gate to GitLab merge requests](how-to/gitlab-merge-request-feedback.md), [register the OpenCTEM GitHub App](how-to/github-app.md)
- [Verify a domain for EASM](how-to/verify-a-domain-for-easm.md), [EASM monitoring settings](how-to/easm-monitoring-settings.md)
- [Mark things out of scope, and how it reaches sensors](how-to/mark-out-of-scope.md)
- [Connect your AI over MCP](how-to/connect-your-ai-over-mcp.md), [let an outside agent verify a finding](how-to/verify-a-finding-with-an-agent.md)
- [A person cannot sign in](how-to/a-person-cannot-sign-in.md) (platform administrators)
- [Blocked target names and exceptions](how-to/blocked-target-names.md) (platform owners)
- [Send mail without an online provider](how-to/send-mail-without-online-smtp.md)
- [Configure Microsoft Entra ID](how-to/configure-entraid.md), [SCIM provisioning](how-to/configure-scim-provisioning.md), [give a team access](how-to/give-a-team-access.md)
- [Configure Jira ticketing](how-to/configure-jira-ticketing.md), [SIEM forwarding](how-to/configure-siem.md)

## Deployment and operations (repository runbooks)

Install and day-to-day operation are documented at
[docs.openctem.io](https://docs.openctem.io). These runbooks stay with the code
because they change with it:

- [Upgrading from v0.8 to v0.9](operations/upgrade-v0.8-to-v0.9.md)
- [Upgrading to CTIS 2.0](operations/ctis-2-upgrade.md)
- [Monitoring and alerting](operations/monitoring.md)
- [Diagnose and get support](operations/diagnose-and-get-support.md): `server doctor` (what is wrong and how to fix it) and `server support-bundle` (an archive without your data, to send to whoever helps you)
- [Hotfix and incident response](operations/hotfix-and-incident-response.md): severity, containment, hotfix release, deploy, rollback, disclosure
- [Moving provider shared addresses into their names' history](operations/provider-address-move.md): the `provider-addresses` command (dry run, apply, restore)
- [Environment variable reference](configuration/environment-variables.md) (generated from `internal/config/env_registry.yaml` by `make env-docs`)
- [Safe deploy and migrations](deployment/safe-deploy-and-migrations.md)
- [Least-privilege database roles](deployment/database-roles.md)
- [Rotating `APP_ENCRYPTION_KEY`](deployment/encryption-key-rotation.md)
- [Recovery kit: the keys a restore needs, encrypted to a passphrase](deployment/recovery-kit.md)
- [Docker (development)](deployment/docker.md), [Kubernetes requirements](deployment/kubernetes.md), [Redis](redis-production-guide.md)
- [Install from the release archives (no containers, systemd)](deployment/binary-install.md)
- [Private registries and air-gapped installs](deployment/air-gapped.md)
