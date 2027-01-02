package audit

import "fmt"

// Action represents the type of action performed.
type Action string

const (
	// User actions
	ActionUserCreated     Action = "user.created"
	ActionUserUpdated     Action = "user.updated"
	ActionUserDeleted     Action = "user.deleted"
	ActionUserSuspended   Action = "user.suspended"
	ActionUserActivated   Action = "user.activated"
	ActionUserDeactivated Action = "user.deactivated"
	ActionUserLogin       Action = "user.login"
	ActionUserLogout      Action = "user.logout"

	// Tenant actions
	ActionTenantCreated                Action = "tenant.created"
	ActionTenantUpdated                Action = "tenant.updated"
	ActionTenantDeleted                Action = "tenant.deleted"
	ActionTenantSettingsUpdated        Action = "tenant.settings_updated"
	ActionTenantModulesUpdated         Action = "tenant.modules_updated"
	ActionTenantRiskScoringUpdated     Action = "tenant.risk_scoring_updated"
	ActionTenantRiskScoresRecalculated Action = "tenant.risk_scores_recalculated"
	ActionTenantAssetSourceUpdated     Action = "tenant.asset_source_updated" // asset source precedence (RFC-069)
	ActionTenantAssetLifecycleUpdated  Action = "tenant.asset_lifecycle_updated"
	// ActionTenantRetestUpdated records a change to the tenant's auto-retest
	// settings (RFC-039).
	ActionTenantRetestUpdated Action = "tenant.retest_updated"
	// ActionTenantClosureUpdated records a change to the organization's
	// closing mode (which findings the platform closes without a person).
	ActionTenantClosureUpdated Action = "tenant.closure_updated"
	// ActionTenantVulnMatchingUpdated records a change to the organization's
	// vulnerability matching policy (RFC-066).
	ActionTenantVulnMatchingUpdated Action = "tenant.vuln_matching_updated"

	// Idle-organization policy (docs/architecture/idle-workspaces.md).
	ActionTenantIdleReminded      Action = "tenant.idle_reminded"
	ActionTenantIdleReadOnly      Action = "tenant.idle_read_only"
	ActionTenantIdleFinalWarning  Action = "tenant.idle_final_warning"
	ActionTenantIdleDeletionDue   Action = "tenant.idle_deletion_due"
	ActionTenantIdleReactivated   Action = "tenant.idle_reactivated"
	ActionTenantIdlePolicyChanged Action = "tenant.idle_policy_changed"
	// Organization suspension by a platform administrator
	// (docs/architecture/organization-suspension.md).
	ActionTenantSuspended   Action = "tenant.suspended"
	ActionTenantUnsuspended Action = "tenant.unsuspended"
	// Organization deletion with a grace period
	// (docs/architecture/organization-deletion.md).
	ActionTenantDeletionScheduled Action = "tenant.deletion_scheduled"
	ActionTenantDeletionCancelled Action = "tenant.deletion_canceled"
	// ActionTenantEvidenceUpdated records a change to the tenant's evidence
	// settings (how long revealable secret values are kept).
	ActionTenantEvidenceUpdated Action = "tenant.evidence_updated"
	// ActionTenantCredentialSettingsUpdated records a change to the
	// organization's leaked-credential policy (whether secret values are kept).
	ActionTenantCredentialSettingsUpdated Action = "tenant.credential_settings_updated"
	// ActionTenantCyclePolicyUpdated records a change to the organization's
	// CTEM cycle policy (whether the coverage SLO blocks closing a cycle).
	ActionTenantCyclePolicyUpdated Action = "tenant.cycle_policy_updated"

	// ActionCTEMCycleCloseOverridden records a person closing a CTEM cycle
	// although its validation coverage check could not run, with the reason.
	ActionCTEMCycleCloseOverridden Action = "ctem_cycle.close_overridden"
	// ActionTenantSharedSensorsUpdated records the owner's shared sensor
	// opt-out changing.
	ActionTenantSharedSensorsUpdated Action = "tenant.shared_sensors_updated"

	// Asset lifecycle transitions. Emitted per batch run (worker)
	// rather than per asset so the audit log stays scannable.
	// Metadata carries counts + bounded lists of affected asset IDs.
	ActionAssetLifecycleRun Action = "asset.lifecycle_run"
	// ActionAssetProviderAddressesMoved: the provider-addresses command
	// folded an organization's provider shared addresses into its names'
	// address history, moved their name services to the names and archived
	// the plain ones (one entry per run, with counts).
	ActionAssetProviderAddressesMoved Action = "asset.provider_addresses_moved"
	// ActionAssetProviderAddressesRestored: the command restored what such a
	// run changed.
	ActionAssetProviderAddressesRestored Action = "asset.provider_addresses_restored"
	// ActionAssetLivenessApplied: a liveness pass changed asset liveness
	// states, or closed or reopened findings of gone assets
	// (docs/architecture/asset-liveness.md). Each finding move also has its
	// own finding.status_changed row.
	ActionAssetLivenessApplied    Action = "asset.liveness_applied"
	ActionAssetMarkedStale        Action = "asset.marked_stale"
	ActionAssetReactivated        Action = "asset.reactivated"
	ActionAssetLifecycleSnoozed   Action = "asset.lifecycle_snoozed"
	ActionAssetLifecycleUnsnoozed Action = "asset.lifecycle_unsnoozed"
	// ActionAssetAttributionDecided: a person set whether an asset is the
	// organization's (RFC-036 attribution review).
	ActionAssetAttributionDecided Action = "asset.attribution_decided"
	// ActionAssetAttributionAutoConfirmed: the platform confirmed discovered
	// names that a scope target or seed of the organization covers (RFC-054
	// §4.3). A system decision; one event per run and organization.
	ActionAssetAttributionAutoConfirmed Action = "asset.attribution_auto_confirmed"
	// ActionAssetAttributionChildrenLinked: the platform linked discovered
	// services, certificates and web endpoints to the host they were seen
	// on; from then on they carry the host's attribution state
	// (research/117). A system event; one per run and organization.
	ActionAssetAttributionChildrenLinked Action = "asset.attribution_children_linked"
	// ActionScopeSettingsUpdated: the organization's scope settings changed
	// (RFC-054 §6.3).
	ActionScopeSettingsUpdated Action = "scope.settings_updated"
	// ActionScopeTargetApproved / Rejected: an approver decided a pending
	// scope entry (RFC-054 §6.1).
	ActionScopeTargetApproved Action = "scope_target.approved"
	ActionScopeTargetRejected Action = "scope_target.rejected"
	// Bug-bounty programs (RFC-065). TermsAccepted is the attestation that
	// puts a program's entries into effect instead of approvals.
	ActionBountyProgramImported      Action = "bounty_program.imported"
	ActionBountyProgramTermsAccepted Action = "bounty_program.terms_accepted"
	ActionBountyProgramScopeReplaced Action = "bounty_program.scope_replaced"
	ActionBountyProgramPaused        Action = "bounty_program.paused"
	ActionBountyProgramResumed       Action = "bounty_program.resumed"
	ActionBountyProgramEnded         Action = "bounty_program.ended"
	// ActionBountyProgramSourceSet / Synced: where a program's scope comes
	// from, and a sync that narrowed it or suspended it (RFC-065 §14).
	ActionBountyProgramSourceSet Action = "bounty_program.source_set"
	ActionBountyProgramSynced    Action = "bounty_program.synced"
	// ActionBountyProgramViewed: someone read a private program (RFC-065 §15.3).
	ActionBountyProgramViewed Action = "bounty_program.viewed"
	// ActionBountyProgramSubscribed: an organization follows a public program
	// (RFC-065 §16).
	ActionBountyProgramSubscribed Action = "bounty_program.subscribed"
	// ActionBountyProgramChannelAttached / Detached: a notification
	// integration receives (or stops receiving) events about a private
	// program's assets; ActionBountyProgramOrgChannelsChanged: an owner let
	// them reach every organization-wide integration, or stopped it, with a
	// reason (RFC-065 §15.4).
	ActionBountyProgramChannelAttached    Action = "bounty_program.channel_attached"
	ActionBountyProgramChannelDetached    Action = "bounty_program.channel_detached"
	ActionBountyProgramOrgChannelsChanged Action = "bounty_program.org_channels_changed"
	// Authorization letters (RFC-065 §13).
	ActionScopeLetterUploaded Action = "scope_letter.uploaded"
	ActionScopeLetterRevoked  Action = "scope_letter.revoked"
	// ActionScopeTargetSelfApproved: an owner approved their own pending
	// scope entry because no other approver existed, with a fresh
	// authenticator code and a reason (RFC-054 §7). High severity.
	ActionScopeTargetSelfApproved Action = "scope_target.self_approved"
	// ActionScopeTargetApproversReminded: someone reminded the approvers of
	// a pending scope entry.
	ActionScopeTargetApproversReminded Action = "scope_target.approvers_reminded"
	// ActionScopeTargetAttested: someone confirmed that a t2 entry keeps
	// intrusive probes; ActionScopeTargetAttestationRequested: the system
	// asked for it; ActionScopeTargetT2Downgraded: nobody confirmed in time
	// and the system set the entry to t1 (RFC-054 §12.5).
	ActionScopeTargetAttested             Action = "scope_target.attested"
	ActionScopeTargetAttestationRequested Action = "scope_target.attestation_requested"
	ActionScopeTargetT2Downgraded         Action = "scope_target.t2_downgraded"
	// ActionAssetCreateMerged: a repository create (the SCM import) matched an
	// existing repository asset and attached its SCM data to it. POST
	// /assets no longer merges (a duplicate is a 409); older rows from it
	// keep this action. Metadata lists the changed field names.
	ActionAssetCreateMerged Action = "asset.create_merged"
	// ActionAssetGovernedTagsChanged: a person changed a tag that a team
	// access rule, scan approval rule, scan window or assignment rule reads.
	// A refused attempt is recorded with the result "denied". Metadata names
	// the tags and the kinds of rule.
	ActionAssetGovernedTagsChanged Action = "asset.governed_tags_changed"

	// Human changes to assets (API/UI). Metadata carries the names of the
	// changed fields, counts and ids, never field values.
	ActionAssetCreated           Action = "asset.created"
	ActionAssetUpdated           Action = "asset.updated"
	ActionAssetDeleted           Action = "asset.deleted"
	ActionAssetRestored          Action = "asset.restored"
	ActionAssetStatusChanged     Action = "asset.status_changed"
	ActionAssetBulkStatusChanged Action = "asset.bulk_status_changed"
	// ActionAssetBulkTagsChanged: tags added to or removed from many assets
	// at once. Metadata: the tags added and removed, the changed asset ids
	// and the counts.
	ActionAssetBulkTagsChanged Action = "asset.bulk_tags_changed"
	// ActionAssetKeptHidden: a person said that archived or retired assets
	// stay hidden although a source reported them again.
	ActionAssetKeptHidden        Action = "asset.kept_hidden"
	ActionAssetCrownJewelChanged Action = "asset.crown_jewel_changed"
	ActionAssetImported          Action = "asset.imported"
	// ActionAssetRenamed: a repository asset took its code host's current
	// name (found by the host's immutable repository id after a rename or
	// transfer). Metadata: old and new name, provider, repository id, source.
	ActionAssetRenamed Action = "asset.renamed"

	// Membership actions
	ActionMemberAdded       Action = "member.added"
	ActionMemberRemoved     Action = "member.removed"
	ActionMemberRoleChanged Action = "member.role_changed"
	// ActionOwnerRoleDriftRemoved: the owner removed an owner role row held by a
	// member whose membership label is not owner (a co-owner planted before
	// system roles were limited to the membership routes).
	ActionOwnerRoleDriftRemoved Action = "owner_role_drift_removed"
	ActionMemberSuspended       Action = "member.suspended"
	ActionMemberReactivated     Action = "member.reactivated"
	// ActionMemberOffboarded: access stripped, owned work reassigned, the
	// membership kept as a tombstone (member lifecycle, RFC-050).
	ActionMemberOffboarded Action = "member.offboarded"
	// ActionMemberDataErased: an offboarded person's name and email were
	// anonymised (owner only).
	ActionMemberDataErased Action = "member.data_erased"
	// Self-service account deletion (RFC-104): asked, canceled by signing in
	// again, and the account erased after the grace period.
	ActionAccountDeletionRequested Action = "account.deletion_requested"
	ActionAccountDeletionCanceled  Action = "account.deletion_canceled"
	ActionAccountErased            Action = "account.erased"
	// The review of who has access: started, rows kept, finished (with the
	// hash of the frozen result) and downloaded.
	ActionAccessReviewStarted  Action = "access_review.started"
	ActionAccessReviewDecided  Action = "access_review.decided"
	ActionAccessReviewFinished Action = "access_review.finished"
	ActionAccessReviewExported Action = "access_review.exported"
	// ActionMemberLeft: a member left the organization themselves.
	ActionMemberLeft Action = "member.left"
	// ActionMemberAccessChanged: the end date of an external member's access
	// was changed (RFC-058).
	ActionMemberAccessChanged Action = "member.access_changed"
	// Ownership transfer (RFC-095): the owner asked a member to take the
	// organization; the member accepted (the owner changed), declined, or
	// the owner canceled.
	ActionMemberOwnershipTransferRequested Action = "member.ownership_transfer_requested"
	ActionMemberOwnershipTransferred       Action = "member.ownership_transferred"
	ActionMemberOwnershipTransferCanceled  Action = "member.ownership_transfer_canceled"
	ActionMemberOwnershipTransferDeclined  Action = "member.ownership_transfer_declined"
	ActionMemberOwnershipTransferExpired   Action = "member.ownership_transfer_expired"
	// Ownership invitations of an organization a platform administrator
	// created for an existing account.
	ActionMemberOwnerInvitationSent     Action = "member.owner_invitation_sent"
	ActionMemberOwnerInvitationResent   Action = "member.owner_invitation_resent"
	ActionMemberOwnerInvitationCanceled Action = "member.owner_invitation_canceled"
	ActionMemberOwnerInvitationAccepted Action = "member.owner_invitation_accepted"
	ActionMemberOwnerInvitationDeclined Action = "member.owner_invitation_declined"

	// Invitation actions
	ActionInvitationCreated  Action = "invitation.created"
	ActionInvitationAccepted Action = "invitation.accepted"
	ActionInvitationDeleted  Action = "invitation.deleted"
	ActionInvitationExpired  Action = "invitation.expired"

	// Repository actions
	ActionRepositoryCreated  Action = "repository.created"
	ActionRepositoryUpdated  Action = "repository.updated"
	ActionRepositoryDeleted  Action = "repository.deleted"
	ActionRepositoryArchived Action = "repository.archived"

	// Component actions
	ActionComponentCreated Action = "component.created"
	ActionComponentUpdated Action = "component.updated"
	ActionComponentDeleted Action = "component.deleted"

	// Vulnerability actions
	ActionVulnerabilityCreated Action = "vulnerability.created"
	ActionVulnerabilityUpdated Action = "vulnerability.updated"
	ActionVulnerabilityDeleted Action = "vulnerability.deleted"

	// Finding actions
	ActionFindingCreated       Action = "finding.created"
	ActionFindingUpdated       Action = "finding.updated"
	ActionFindingDeleted       Action = "finding.deleted"
	ActionFindingStatusChanged Action = "finding.status_changed"
	ActionFindingTriaged       Action = "finding.triaged"
	ActionFindingVerified      Action = "finding.verified"
	ActionFindingAssigned      Action = "finding.assigned"
	ActionFindingUnassigned    Action = "finding.unassigned"
	// Who checks the finding (docs/specs/reviewer-and-fixer.md).
	ActionFindingReviewerSet     Action = "finding.reviewer_set"
	ActionFindingReviewerCleared Action = "finding.reviewer_cleared"
	ActionFindingCommented       Action = "finding.commented"
	ActionFindingBulkUpdated     Action = "finding.bulk_updated"
	// Ready to close: a person confirmed or dismissed proposed closes, or
	// reopened a finding the platform closed by itself ("not fixed").
	ActionFindingClosureConfirmed  Action = "finding.closure_confirmed"
	ActionFindingClosureDismissed  Action = "finding.closure_dismissed"
	ActionFindingAutoCloseReopened Action = "finding.auto_close_reopened"
	// ActionFindingKeepOpenEnded: a person took back the choice to keep a
	// finding open (finding.closure_dismissed records the choice).
	ActionFindingKeepOpenEnded Action = "finding.keep_open_ended"
	// ActionFindingEvidenceAdded records a manually-attached piece of evidence
	// (note/file) on a generic (non-pentest) finding.
	ActionFindingEvidenceAdded Action = "finding.evidence_added"
	// ActionFindingEvidenceDeleted records the removal of a manually-attached
	// evidence note from a generic (non-pentest) finding.
	ActionFindingEvidenceDeleted Action = "finding.evidence_deleted"
	// ActionFindingTicketLinked records a person linking an existing tracker
	// issue to a finding; ActionFindingTicketUnlinked removing a link.
	ActionFindingTicketLinked   Action = "finding.ticket_linked"
	ActionFindingTicketUnlinked Action = "finding.ticket_unlinked"
	// ActionFindingEvidenceRevealed records a reveal of masked secret values
	// in a finding's evidence: the item, the placeholders and the purpose
	// (view, copy, copy_curl). Never the values.
	ActionFindingEvidenceRevealed Action = "finding.evidence_revealed"
	// ActionFindingEvidenceUpdated records a change to the role or order of a
	// finding's evidence items.
	ActionFindingEvidenceUpdated Action = "finding.evidence_updated"
	// ActionFindingProofOverridden records a pentest finding confirmed without
	// a proof basis, on the stated reason.
	ActionFindingProofOverridden Action = "finding.proof_basis_overridden"
	// ActionFindingRemediationStepAdded records a manually-appended remediation
	// step on a generic finding.
	ActionFindingRemediationStepAdded Action = "finding.remediation_step_added"
	// ActionFindingRetestRequested records a user pressing "Retest now" on a
	// finding (RFC-039): who, which finding, which template against which target.
	ActionFindingRetestRequested Action = "finding.retest_requested"
	// ActionFindingVerificationChecklistUpdated records a change to a
	// finding's verification checklist: which items changed, whether it is now
	// complete and who completed it. The notes text is not recorded.
	ActionFindingVerificationChecklistUpdated Action = "finding.verification_checklist_updated"
	// ActionFindingRetestCheckSaved / Removed / Approved record a person
	// attaching, changing, removing or approving a finding's retest check
	// (docs/architecture/finding-retest-checks.md): the template, its
	// digest and its tier.
	ActionFindingRetestCheckSaved    Action = "finding.retest_check_saved"
	ActionFindingRetestCheckRemoved  Action = "finding.retest_check_removed"
	ActionFindingRetestCheckApproved Action = "finding.retest_check_approved"
	// ActionFindingClassified records a change to a finding's classification
	// (CVE, CVSS, CWE, OWASP ids): the old and new values.
	ActionFindingClassified Action = "finding.classified"
	// ActionFindingTagsChanged records tags added to or removed from a finding
	// by a person, a program or an automation, with both lists.
	ActionFindingTagsChanged Action = "finding.tags_changed"
	// ActionFindingCommentReactionRemoved records an administrator removing
	// another member's reaction from a finding comment (moderation). A
	// person adding or removing their own reaction is not audited.
	ActionFindingCommentReactionRemoved Action = "finding.comment_reaction_removed"
	// ActionFindingCommentEdited records the author changing a finding
	// comment: the previous and new text are kept in the activity trail.
	ActionFindingCommentEdited Action = "finding.comment_edited"
	// ActionFindingCommentDeleted records the author deleting a finding
	// comment; the original text stays in the activity trail.
	ActionFindingCommentDeleted Action = "finding.comment_deleted"
	// ActionFindingDuplicateMarked records a user folding a finding into the
	// one it duplicates (RFC-043 §9): which finding, into which, both statuses.
	ActionFindingDuplicateMarked Action = "finding.duplicate_marked"
	// ActionFindingLocationChanged records the software vulnerability
	// matcher adding a service to a finding or moving the state of one of
	// its services (affected, fixed, not affected), and the location merge
	// command folding or restoring a per-service duplicate.
	ActionFindingLocationChanged Action = "finding.location_changed"
	// ActionFindingIssueUnlinked records a user taking a finding out of a
	// same-issue group.
	ActionFindingIssueUnlinked Action = "finding.issue_unlinked"
	// ActionFindingBountyReportChanged records a change of a bug-bounty
	// finding's report fields (RFC-121), with the old and new value of every
	// changed field (reward and disclosure included).
	ActionFindingBountyReportChanged Action = "finding.bounty_report_changed"
	// ActionFindingsRefingerprinted records one run of the refingerprint
	// command re-keying a tenant's findings to the current identity recipe:
	// counts re-keyed and merged, and the run id. One entry per tenant per run.
	ActionFindingsRefingerprinted Action = "findings.refingerprinted"
	// ActionFindingsOpenWorkRecounted records one run of the open-work-recount
	// command filling or emptying the recounted work of stored trend days: the
	// number of days, and the run. One entry per tenant per run.
	ActionFindingsOpenWorkRecounted Action = "findings.open_work_recounted"
	// ActionFindingsReclassified records one run of the refingerprint
	// command moving a tenant's informational template-scan findings to
	// exposures (closure reason reclassified_exposure, never fixed): the
	// counts and the run id. One entry per tenant per run.
	ActionFindingsReclassified Action = "findings.reclassified"
	// ActionAssetsMerged records one run of the repomerge command folding a
	// tenant's duplicate repository assets together: counts, and the run id.
	// One entry per tenant per run.
	ActionAssetsMerged Action = "assets.merged"
	// ActionFindingSLACorrected records one run of the sla-correct command on
	// a tenant: deadlines put back (or a run reverted), counts and the run id.
	ActionFindingSLACorrected Action = "finding.sla_corrected"
	// ActionWebEndpointsBackfilled records one run of the refingerprint
	// command recording the endpoints a tenant's open findings prove
	// (-finding-endpoints): counts and the run id. One entry per tenant per
	// run that changed something.
	ActionWebEndpointsBackfilled Action = "web_endpoints.backfilled"
	// ActionFindingSeverityChanged records a change of a finding's effective
	// severity by a person: an override, a restore of the reported severity,
	// or an approved request (old, new, reported severity, reason).
	ActionFindingSeverityChanged Action = "finding.severity_changed"
	// ActionFindingSeverityRequested records a severity downgrade that waits
	// for the approval the organization's policy asks for.
	ActionFindingSeverityRequested Action = "finding.severity_requested"
	// ActionFindingSeverityRequestClosed records a severity request rejected
	// by an approver or withdrawn by its requester.
	ActionFindingSeverityRequestClosed Action = "finding.severity_request_closed"

	// Branch actions
	ActionBranchCreated    Action = "branch.created"
	ActionBranchUpdated    Action = "branch.updated"
	ActionBranchDeleted    Action = "branch.deleted"
	ActionBranchScanned    Action = "branch.scanned"
	ActionBranchSetDefault Action = "branch.set_default"

	// SLA Policy actions
	ActionSLAPolicyCreated Action = "sla_policy.created"

	// Saved list views (D15).
	ActionSavedViewCreated Action = "saved_view.created"
	ActionSavedViewUpdated Action = "saved_view.updated"
	ActionSavedViewDeleted Action = "saved_view.deleted"
	ActionSLAPolicyUpdated Action = "sla_policy.updated"
	ActionSLAPolicyDeleted Action = "sla_policy.deleted"

	// Scan actions
	// Exploration leads (docs/architecture/exploration.md): every state
	// change and approval of a lead is audited.
	ActionExplorationLeadOpened    Action = "exploration.lead_opened"
	ActionExplorationLeadApproved  Action = "exploration.lead_approved"
	ActionExplorationLeadDismissed Action = "exploration.lead_dismissed"
	ActionExplorationLeadState     Action = "exploration.lead_state_changed"
	ActionExplorationLeadVerdict   Action = "exploration.lead_verdict"

	ActionScanStarted   Action = "scan.started"
	ActionScanCompleted Action = "scan.completed"
	ActionScanFailed    Action = "scan.failed"

	// Security actions
	ActionAuthLogin        Action = "auth.login"
	ActionAuthLogout       Action = "auth.logout"
	ActionAuthRegister     Action = "auth.register"
	ActionAuthFailed       Action = "auth.failed"
	ActionPermissionDenied Action = "permission.denied"
	ActionTokenRevoked     Action = "token.revoked"

	// Account security actions (the user acting on their own account).
	ActionAuthMFAEnabled                  Action = "auth.mfa_enabled"
	ActionAuthMFADisabled                 Action = "auth.mfa_disabled"
	ActionAuthMFAReset                    Action = "auth.mfa_reset"
	ActionAuthMFAFailed                   Action = "auth.mfa_failed"
	ActionAuthMFARecoveryCodeUsed         Action = "auth.mfa_recovery_code_used"
	ActionAuthMFARecoveryCodesRegenerated Action = "auth.mfa_recovery_codes_regenerated"
	ActionAuthMFAReplaced                 Action = "auth.mfa_replaced"
	// ActionAuthSetupCodeRequested: an owner asked for a two-factor setup code
	// by mail, sent or refused. The code is never recorded.
	ActionAuthSetupCodeRequested Action = "auth.setup_code_requested"
	// ActionPlatformUserSetupCodeIssued: a two-factor setup code handed out
	// from the console, recorded in the organization it is for.
	ActionPlatformUserSetupCodeIssued Action = "platform_user.setup_code_issued"
	ActionAuthSessionRevoked          Action = "auth.session_revoked"
	ActionAuthPasswordChanged         Action = "auth.password_changed"
	// A social sign-in identity (Google, GitHub, Microsoft) was linked to or
	// unlinked from the account: by the person from Account > Security or
	// after signing in to the account. Older rows may carry how=automatic from a
	// removed feature.
	ActionAuthIdentityLinked   Action = "auth.identity_linked"
	ActionAuthIdentityUnlinked Action = "auth.identity_unlinked"
	// Step-up re-authentication: the signed-in user proved their identity
	// again (TOTP or password) before a sensitive action, or failed to.
	ActionAuthStepUp       Action = "auth.step_up"
	ActionAuthStepUpFailed Action = "auth.step_up_failed"

	// Settings actions
	ActionSettingsUpdated Action = "settings.updated"

	// Data actions
	ActionDataExported Action = "data.exported"
	ActionDataImported Action = "data.imported"

	// Sensor actions
	ActionSensorCreated     Action = "sensor.created"
	ActionSensorUpdated     Action = "sensor.updated"
	ActionSensorDeleted     Action = "sensor.deleted"
	ActionSensorActivated   Action = "sensor.activated"
	ActionSensorDeactivated Action = "sensor.deactivated"
	// ActionSensorPaused and ActionSensorResumed record a pause: no new work,
	// running jobs finish.
	ActionSensorPaused         Action = "sensor.paused"
	ActionSensorResumed        Action = "sensor.resumed"
	ActionSensorRevoked        Action = "sensor.revoked"
	ActionSensorKeyRegenerated Action = "sensor.key_regenerated"
	ActionSensorConnected      Action = "sensor.connected"
	ActionSensorDisconnected   Action = "sensor.disconnected"
	// ActionSensorKeyRenewed records a sensor rotating its OWN credential via
	// POST /agent/renew (self-service), as opposed to the admin
	// hard rotation recorded by ActionSensorKeyRegenerated.
	ActionSensorKeyRenewed Action = "sensor.key_renewed"
	// ActionSensorKeyRenewalRefused records a renewal refused because the key
	// it authenticated with was revoked, expired or regenerated (or the
	// sensor disabled) before it could rotate. A security signal: the old
	// key is still in use after an administrator killed it.
	ActionSensorKeyRenewalRefused Action = "sensor.key_renewal_refused"
	// ActionSensorIdentityCloned records the platform seeing two live sensor
	// processes use the same key (RFC-032 Phase 0 clone detection).
	ActionSensorIdentityCloned Action = "sensor.identity_cloned"
	// ActionSensorJobRefusedByLocalPolicy records a sensor refusing a job
	// because the local policy its network owner installed forbids it
	// (RFC-040 §5.7, detection A11): the platform asked for something the
	// owner does not allow.
	ActionSensorJobRefusedByLocalPolicy Action = "sensor.job_refused_local_policy"
	// ActionSensorOptInChanged records an organization turning its
	// interactsh or custom-template switch for sensor jobs on (critical,
	// alerted) or off (research/25 D3, D9).
	ActionSensorOptInChanged Action = "sensor.opt_in_changed"
	// ActionSensorContentRefreshRequested records an administrator asking a
	// sensor (or the fleet) to refresh its scanner content (RFC-031).
	ActionSensorContentRefreshRequested Action = "sensor.content_refresh_requested"
	// ActionSensorContentPolicyUpdated records a change of the tenant's
	// scanner content policy (RFC-031).
	ActionSensorContentPolicyUpdated Action = "sensor.content_policy_updated"
	// ActionSensorCommandsReleased records the platform taking back the
	// commands a sensor held when it was revoked or disabled (RFC-040 §5.2):
	// which were re-queued for another sensor and which were failed.
	ActionSensorCommandsReleased Action = "sensor.commands_released"

	// ActionIntegrationSyncRequested records a connector sync queued for an
	// integration's sensor (RFC-047), by a person or by the schedule.
	ActionIntegrationSyncRequested Action = "integration.sync_requested"
	// ActionIntegrationScopePulled records that a connector read what its
	// source is set to scan and it changed (counts only).
	ActionIntegrationScopePulled Action = "integration.scope_pulled"

	// Sensor results without a command (RFC-040 §5.3).
	// ActionSensorResultsQuarantined records an unsolicited report held for
	// review instead of applied.
	ActionSensorResultsQuarantined Action = "sensor.results_quarantined"
	// ActionSensorResultsAccepted records a person accepting a quarantined
	// report (it is then applied).
	ActionSensorResultsAccepted Action = "sensor.results_accepted"
	// ActionSensorResultsDiscarded records a person discarding one.
	ActionSensorResultsDiscarded Action = "sensor.results_discarded"
	// ActionSensorResultAutoAccepted records the platform releasing a held
	// (out of contract) report because its tool's verified descriptor now
	// declares what the report carries. The actor is the system.
	ActionSensorResultAutoAccepted Action = "sensor_result.auto_accepted"
	// ActionSensorResultPolicyUpdated records a change of the tenant's
	// policy for unsolicited sensor results.
	ActionSensorResultPolicyUpdated Action = "sensor.result_policy_updated"
	// ActionSensorResultsOutsideJob records report items a sensor sent for a
	// command that lie outside the command's targets: recorded as
	// discoveries that grant nothing, and refused past the per-report cap.
	ActionSensorResultsOutsideJob Action = "sensor.results_outside_job"
	// ActionSensorLateResultsApplied records a late report applied as
	// observations: the results of a run that lost its lease, sent by the
	// sensor that held it, kept inside that run's targets and tool. It
	// never completes or settles the run that replaced the lost one.
	ActionSensorLateResultsApplied Action = "sensor.late_results_applied"
	// ActionSensorResultContractMismatch records a verified first-party
	// tool reporting a type its signed descriptor does not declare: the
	// in-scope part was ingested and flagged.
	ActionSensorResultContractMismatch Action = "sensor_result.contract_mismatch"

	// Pairing and key-bound identity (RFC-052). Expected: an administrator
	// created a reverse-mode code. Approved: a key was bound to the
	// organization (high; administrators notified). Denied: a request was
	// refused. Completed: the sensor confirmed its identity. Repaired: an
	// existing sensor's keys were replaced by a pairing (high). KeyRevoked:
	// one key of a key-bound sensor was revoked. IdentityPolicyChanged: the
	// organization allowed or stopped bearer-key sensors.
	ActionSensorPairingExpected  Action = "sensor.pairing_expected"
	ActionSensorPairingApproved  Action = "sensor.pairing_approved"
	ActionSensorPairingDenied    Action = "sensor.pairing_denied"
	ActionSensorPairingCompleted Action = "sensor.pairing_completed"
	// Superseded: a sensor started pairing again with the same key and its
	// earlier request, never approved, was closed.
	ActionSensorPairingSuperseded Action = "sensor.pairing_superseded"
	// LookupLocked: a user hit the failed pairing-code lookup limit (high).
	ActionSensorPairingLookupLocked Action = "sensor.pairing_lookup_locked"
	// CodeRefused: a sensor started pairing with a code of the organization
	// that no longer pairs (expired, used, canceled, or held by another
	// sensor); the code was not used.
	ActionSensorPairingCodeRefused Action = "sensor.pairing_code_refused"
	ActionSensorRepaired           Action = "sensor.repaired"
	// Organization enrollment tokens (docs/architecture/sensor-pairing.md).
	ActionSensorEnrollmentTokenCreated Action = "sensor.enrollment_token_created"
	ActionSensorEnrollmentTokenRevoked Action = "sensor.enrollment_token_revoked"
	ActionSensorEnrolled               Action = "sensor.enrolled"
	ActionSensorEnrollmentRefused      Action = "sensor.enrollment_refused"
	ActionSensorKeyRevoked             Action = "sensor.key_revoked"
	// ActionSensorKeyBound: a bearer-key sensor bound its own signing key
	// (its API keys retired, one way); ActionSensorKeyBindRefused: such a
	// bind was refused (policy, proof, state).
	ActionSensorKeyBound          Action = "sensor.key_bound"
	ActionSensorKeyBindRefused    Action = "sensor.key_bind_refused"
	ActionSensorIdentityPolicySet Action = "sensor.identity_policy_changed"

	// Per-sensor grants (RFC-052 §5). GrantChanged: an administrator changed
	// a sensor's grant or trust level (high when it widened; the diff names
	// every dimension). ClaimRefusedGrant: a sensor tried to claim a job its
	// grant does not cover. CredentialRefused: the job carried credentials
	// the sensor may not receive. PushRefusedGrant: a sensor sent results
	// without a job and its grant does not allow push ingest.
	ActionSensorGrantChanged      Action = "sensor.grant_changed"
	ActionSensorClaimRefusedGrant Action = "sensor.claim_refused_grant"
	ActionSensorCredentialRefused Action = "sensor.credential_refused"
	ActionSensorPushRefusedGrant  Action = "sensor.push_refused_grant"

	// Scan zone actions (RFC-023): every change to a zone or to which sensors
	// serve it.
	ActionScanZoneCreated          Action = "scan_zone.created"
	ActionScanZoneUpdated          Action = "scan_zone.updated"
	ActionScanZoneDeleted          Action = "scan_zone.deleted"
	ActionScanZoneSensorAssigned   Action = "scan_zone.sensor_assigned"
	ActionScanZoneSensorUnassigned Action = "scan_zone.sensor_unassigned"

	// Proxy pool actions (RFC-034): every change to a pool, its endpoints or
	// credentials, a sensor's network path, and the platform quarantining an
	// endpoint.
	// Organization wordlists (docs/architecture/wordlists.md): metadata
	// only (name, version, lines), never the labels.
	ActionWordlistCreated Action = "wordlist.created"
	ActionWordlistUpdated Action = "wordlist.updated"
	ActionWordlistDeleted Action = "wordlist.deleted"

	// Organization detection rules (docs/architecture/rule-packs.md).
	ActionContentRuleCreated Action = "content_rule.created"
	ActionContentRuleUpdated Action = "content_rule.updated"
	ActionContentRuleDeleted Action = "content_rule.deleted"

	ActionProxyPoolCreated            Action = "proxy_pool.created"
	ActionProxyPoolUpdated            Action = "proxy_pool.updated"
	ActionProxyPoolDeleted            Action = "proxy_pool.deleted"
	ActionProxyPoolEndpointsChanged   Action = "proxy_pool.endpoints_changed"
	ActionProxyPoolCredentialsChanged Action = "proxy_pool.credentials_changed"
	ActionProxyPoolEndpointUpdated    Action = "proxy_pool.endpoint_updated"
	ActionProxyPoolEndpointQuarantine Action = "proxy_pool.endpoint_quarantined"
	// ActionProxyPoolTestRequested: an administrator asked sensors to test a
	// pool's endpoints (one entry per sensor asked).
	ActionProxyPoolTestRequested Action = "proxy_pool.test_requested"
	// ActionProxyPoolTested: a sensor finished testing a pool (the outcome
	// per endpoint class, never an address or a credential).
	ActionProxyPoolTested          Action = "proxy_pool.tested"
	ActionSensorNetworkPathChanged Action = "sensor.network_path_changed"

	// API key (oct_) actions — tenant-scoped programmatic credentials.
	ActionAPIKeyCreated Action = "api_key.created"
	ActionAPIKeyRevoked Action = "api_key.revoked"
	ActionAPIKeyDeleted Action = "api_key.deleted"

	// Credential (Secret Store) actions
	ActionCredentialCreated  Action = "credential.created"
	ActionCredentialUpdated  Action = "credential.updated"
	ActionCredentialDeleted  Action = "credential.deleted"
	ActionCredentialAccessed Action = "credential.accessed"
	// ActionCredentialRevealed records that a user was shown a leaked
	// credential's plaintext secret (POST /credentials/{id}/reveal).
	ActionCredentialRevealed Action = "credential.revealed"

	// Template source credential binding: a stored credential is attached to
	// (or detached from) a template source, whose sync sends it to the
	// source's URL.
	ActionTemplateSourceCredentialAttached Action = "template_source.credential_attached"
	ActionTemplateSourceCredentialDetached Action = "template_source.credential_detached"

	// Organization SSO trust (SAML, OIDC identity providers, verified
	// domains). Usually changed by a platform administrator on the
	// organization's behalf, and always recorded in the organization's log.
	ActionSSOSAMLConfigUpdated       Action = "sso.saml_config_updated"
	ActionSSOSAMLConfigDeleted       Action = "sso.saml_config_deleted"
	ActionSSOIdentityProviderCreated Action = "sso.identity_provider_created"
	ActionSSOIdentityProviderUpdated Action = "sso.identity_provider_updated"
	ActionSSOIdentityProviderDeleted Action = "sso.identity_provider_deleted"
	ActionSSOVerifiedDomainAdded     Action = "sso.verified_domain_added"
	ActionSSOVerifiedDomainVerified  Action = "sso.verified_domain_verified"
	ActionSSOVerifiedDomainDeleted   Action = "sso.verified_domain_deleted"
	// ActionSSOBreakGlassUsed: an owner signed in with a password and their
	// second factor to an organization that requires SSO.
	ActionSSOBreakGlassUsed Action = "sso.break_glass_used"
	// ActionOrganizationEntered: a session entered the organization for the
	// first time. ActionOrganizationEntryRefused: a sign-in rule of the
	// organization refused a member (metadata: reason).
	ActionOrganizationEntered      Action = "organization.entered"
	ActionOrganizationEntryRefused Action = "organization.entry_refused"
	// ActionSSOVerifiedDomainJITChanged: a domain's just-in-time provisioning
	// (on/off, role) changed (RFC-058).
	ActionSSOVerifiedDomainJITChanged Action = "sso.verified_domain_jit_changed"
	// ActionSSOVerifiedDomainSignupPolicyChanged: an owner changed what the
	// domain claim does to accounts on it (join, discovery, SSO required,
	// new organizations; RFC-104).
	ActionSSOVerifiedDomainSignupPolicyChanged Action = "sso.verified_domain_signup_policy_changed"
	// Joining by a verified email domain (RFC-104): a colleague joined at
	// once (join policy auto), or asked and an administrator decided.
	ActionMemberJoinedByDomain Action = "member.joined_by_domain"
	ActionJoinRequestCreated   Action = "join_request.created"
	ActionJoinRequestApproved  Action = "join_request.approved"
	ActionJoinRequestRejected  Action = "join_request.rejected"
	// A platform administrator's SAML / identity-provider change waits for an
	// owner of the organization, who approves (applies) or rejects it.
	ActionSSOChangeRequested Action = "sso.change_requested"
	ActionSSOChangeApproved  Action = "sso.change_approved"
	ActionSSOChangeRejected  Action = "sso.change_rejected"
	// ActionSSOOwnerSetupChanged: the platform administrator changed whether
	// owners may set up their organization's sign-in.
	ActionSSOOwnerSetupChanged Action = "sso.owner_setup_changed"
	// An organization's own sign-in setup, before it is turned on.
	ActionSSODraftSaved     Action = "sso.draft_saved"
	ActionSSODraftTested    Action = "sso.draft_tested"
	ActionSSODraftSentBack  Action = "sso.draft_sent_back"
	ActionSSODraftDiscarded Action = "sso.draft_discarded"
	// A platform administrator turned a sign-in connection off at once, locked
	// the sign-in setup, or let connections be changed again.
	ActionSSOConnectionTurnedOff Action = "sso.connection_turned_off"
	ActionSSOLocked              Action = "sso.locked"
	ActionSSOUnlocked            Action = "sso.unlocked"
	// Trusted organizations (RFC-058): recorded in both organizations' logs.
	ActionSSOTrustRequested Action = "sso.trust_requested"
	ActionSSOTrustAccepted  Action = "sso.trust_accepted"
	ActionSSOTrustUpdated   Action = "sso.trust_updated"
	ActionSSOTrustRevoked   Action = "sso.trust_revoked"
	// ActionSCIMGroupMappingsUpdated: the SCIM group -> role mappings were
	// replaced. Changes carry the before/after mapping of every group that
	// changed; mapping a group to or from admin is owner-only.
	ActionSCIMGroupMappingsUpdated Action = "scim.group_mappings_updated"

	// Group actions
	ActionGroupCreated Action = "group.created"
	ActionGroupUpdated Action = "group.updated"
	ActionGroupDeleted Action = "group.deleted"

	// Capability actions
	ActionCapabilityCreated Action = "capability.created"
	ActionCapabilityUpdated Action = "capability.updated"
	ActionCapabilityDeleted Action = "capability.deleted"

	// Tool actions
	ActionToolCreated         Action = "tool.created"
	ActionToolUpdated         Action = "tool.updated"
	ActionToolDeleted         Action = "tool.deleted"
	ActionToolCapabilitiesSet Action = "tool.capabilities_set"
	ActionToolActivated       Action = "tool.activated"
	ActionToolDeactivated     Action = "tool.deactivated"
	// A tenant's configuration of a tool (enabled flag and settings).
	ActionToolConfigUpdated Action = "tool.config_updated"
	ActionToolConfigDeleted Action = "tool.config_deleted"

	// Scope actions: what may be scanned (targets) and what must not be
	// (exclusions). Every change is audited with before/after (RFC-040
	// §5.11); a change that widens what is scanned is high severity.
	ActionScopeTargetCreated     Action = "scope_target.created"
	ActionScopeTargetUpdated     Action = "scope_target.updated"
	ActionScopeTargetDeleted     Action = "scope_target.deleted"
	ActionScopeTargetActivated   Action = "scope_target.activated"
	ActionScopeTargetDeactivated Action = "scope_target.deactivated"
	// ActionScopeTargetReplaced: an entry's pattern was replaced by a new
	// entry (both patterns and the reason in the metadata).
	ActionScopeTargetReplaced Action = "scope_target.replaced"
	// ActionScopeProviderMoved: one provider's scope entries on its shared
	// addresses were moved out of scope (exclusions created, entries
	// deactivated); counts and ids in the metadata.
	ActionScopeProviderMoved Action = "scope_target.provider_moved"
	// ActionScopeProviderKept: the organization chose to keep scanning one
	// provider's scope entries on its shared addresses.
	ActionScopeProviderKept         Action = "scope_target.provider_kept"
	ActionScopeExclusionCreated     Action = "scope_exclusion.created"
	ActionScopeExclusionUpdated     Action = "scope_exclusion.updated"
	ActionScopeExclusionDeleted     Action = "scope_exclusion.deleted"
	ActionScopeExclusionActivated   Action = "scope_exclusion.activated"
	ActionScopeExclusionDeactivated Action = "scope_exclusion.deactivated"
	ActionScopeExclusionApproved    Action = "scope_exclusion.approved"
	ActionScopeExclusionRejected    Action = "scope_exclusion.rejected"
	// ActionScopeEffectsApplied: the platform closed or reopened findings
	// because their assets went out of scope for good or came back
	// (research/320). One entry per reconcile pass per organization.
	ActionScopeEffectsApplied Action = "scope_exclusion.effects_applied"
	// ActionAssetOutOfScope and ActionAssetBackInScope: the platform hid an
	// asset and its findings from the default views, or brought them back,
	// because an exclusion, a "not ours" decision or its archived status
	// changed. One entry per asset, with the cause.
	ActionAssetOutOfScope  Action = "asset.out_of_scope"
	ActionAssetBackInScope Action = "asset.back_in_scope"

	// A person asked for a suppression rule, changed one that waited, or
	// refused one; expired: the platform ended a rule at its end date.
	ActionSuppressionRuleCreated  Action = "suppression_rule.created"
	ActionSuppressionRuleUpdated  Action = "suppression_rule.updated"
	ActionSuppressionRuleRejected Action = "suppression_rule.rejected"
	ActionSuppressionRuleExpired  Action = "suppression_rule.expired"

	// Suppression rule approvals. A self-approval (the owner approving their
	// own rule because nobody else can, owner decision B16) is Critical.
	ActionSuppressionRuleApproved     Action = "suppression_rule.approved"
	ActionSuppressionRuleSelfApproved Action = "suppression_rule.self_approved"
	// A refused own approval (not allowed, no reason, missing or wrong
	// authenticator code) is recorded too, at High.
	ActionSuppressionRuleSelfApprovalRefused Action = "suppression_rule.self_approval_refused"

	// An approver looked at a rule the platform flagged for review (it had
	// no end date) and cleared the flag.
	ActionSuppressionRuleReviewed Action = "suppression_rule.reviewed"

	// A rule was deleted. Its suppressions are lifted in the same step, so the
	// findings it hid return to the open backlog.
	ActionSuppressionRuleDeleted Action = "suppression_rule.deleted"

	// Approval policy on rules (RFC-111): one approval of a rule that needs
	// more (it stays pending), and an approver the policy refused.
	ActionSuppressionRuleSigned          Action = "suppression_rule.signed"
	ActionSuppressionRuleApprovalRefused Action = "suppression_rule.approval_refused"

	// Four-eyes dispositions of high and critical exposures.
	ActionExposureDispositionRequested    Action = "exposure.disposition_requested"
	ActionExposureDispositionApproved     Action = "exposure.disposition_approved"
	ActionExposureDispositionSelfApproved Action = "exposure.disposition_self_approved"
	ActionExposureDispositionRejected     Action = "exposure.disposition_rejected"
	// A refused own approval of a disposition, at High.
	ActionExposureDispositionSelfApprovalRefused Action = "exposure.disposition_self_approval_refused"
	// One person set the disposition of a high or critical exposure alone
	// because the organization's false-positive or risk acceptance level
	// lets them (nobody else looked), at High.
	ActionExposureDispositionDecidedAlone Action = "exposure.disposition_decided_alone"
	// An analyst set or removed the severity override of an exposure.
	ActionExposureSeverityChanged Action = "exposure.severity_changed"

	// Report schedule actions: a schedule mails organization posture to its
	// recipients (members or the allowed domains, D12).
	ActionReportScheduleCreated   Action = "report_schedule.created"
	ActionReportScheduleActivated Action = "report_schedule.activated"
	ActionReportScheduleDeleted   Action = "report_schedule.deleted"
	// A paused schedule stops the digest its recipients rely on.
	ActionReportScheduleDeactivated Action = "report_schedule.deactivated"
	// EASM seeds (RFC-036 §6.3): what discovery expands from.
	ActionEASMSeedCreated Action = "easm_seed.created"
	ActionEASMSeedUpdated Action = "easm_seed.updated"
	ActionEASMSeedDeleted Action = "easm_seed.deleted"

	// Scanner template actions: custom templates are code a sensor runs.
	ActionScannerTemplateCreated    Action = "scanner_template.created"
	ActionScannerTemplateUpdated    Action = "scanner_template.updated"
	ActionScannerTemplateDeprecated Action = "scanner_template.deprecated"
	ActionScannerTemplateDeleted    Action = "scanner_template.deleted"
	// ActionScannerTemplateApproved: a person approved a template version
	// for sensors (RFC-040 §11.5).
	ActionScannerTemplateApproved Action = "scanner_template.approved"

	// Asset Ownership actions
	ActionAssetAssigned         Action = "asset.assigned"
	ActionAssetUnassigned       Action = "asset.unassigned"
	ActionAssetOwnershipUpdated Action = "asset.ownership_updated"

	// Explicit per-user data-scope grants on an asset (asset_access_grants).
	ActionAssetAccessGranted Action = "asset.access_granted"
	ActionAssetAccessRevoked Action = "asset.access_revoked"

	// Asset groups that fill themselves: a rule is set or changed, and a
	// change that brings more assets into a group that teams or scans use.
	ActionAssetGroupRuleChanged Action = "asset_group.rule_changed"
	ActionAssetGroupRuleWidened Action = "asset_group.rule_widened"

	// Permission Set actions
	// Permission sets were removed (permissions come only from roles). The
	// actions stay so historical audit rows still render.
	ActionPermissionSetCreated    Action = "permission_set.created"
	ActionPermissionSetUpdated    Action = "permission_set.updated"
	ActionPermissionSetDeleted    Action = "permission_set.deleted"
	ActionPermissionSetAssigned   Action = "permission_set.assigned"
	ActionPermissionSetUnassigned Action = "permission_set.unassigned"

	// Permission actions
	ActionPermissionGranted Action = "permission.granted"
	ActionPermissionRevoked Action = "permission.revoked"

	// Role actions
	ActionRoleCreated      Action = "role.created"
	ActionRoleUpdated      Action = "role.updated"
	ActionRoleDeleted      Action = "role.deleted"
	ActionRoleAssigned     Action = "role.assigned"
	ActionRoleUnassigned   Action = "role.unassigned"
	ActionUserRolesUpdated Action = "user.roles_updated"

	// Scan workflow actions
	ActionScanWorkflowCreated     Action = "scan_workflow.created"
	ActionScanWorkflowUpdated     Action = "scan_workflow.updated"
	ActionScanWorkflowDeleted     Action = "scan_workflow.deleted"
	ActionScanWorkflowActivated   Action = "scan_workflow.activated"
	ActionScanWorkflowDeactivated Action = "scan_workflow.deactivated"
	ActionScanWorkflowStepCreated Action = "scan_workflow_step.created"
	ActionScanWorkflowStepUpdated Action = "scan_workflow_step.updated"
	ActionScanWorkflowStepDeleted Action = "scan_workflow_step.deleted"
	ActionScanRunTriggered        Action = "scan_run.triggered"
	ActionScanRunCompleted        Action = "scan_run.completed"
	ActionScanRunPartial          Action = "scan_run.partial"
	ActionScanRunFailed           Action = "scan_run.failed"
	ActionScanRunCanceled         Action = "scan_run.canceled"

	// Pentest campaign team actions
	ActionCampaignMemberAdded       Action = "campaign.member_added"
	ActionCampaignMemberRemoved     Action = "campaign.member_removed"
	ActionCampaignMemberRoleChanged Action = "campaign.member_role_changed"
	// A user group added to, changed on or removed from a campaign team.
	ActionCampaignGroupAdded       Action = "campaign.group_added"
	ActionCampaignGroupRemoved     Action = "campaign.group_removed"
	ActionCampaignGroupRoleChanged Action = "campaign.group_role_changed"
	ActionCampaignCreated          Action = "campaign.created"
	ActionCampaignUpdated          Action = "campaign.updated"
	ActionCampaignStatusChanged    Action = "campaign.status_changed"
	ActionCampaignDeleted          Action = "campaign.deleted"
	// Completion sign-off: a member signed off or withdrew, or the lead or an
	// admin changed how many sign-offs completion needs.
	ActionCampaignSignedOff               Action = "campaign.signed_off"
	ActionCampaignSignoffWithdrawn        Action = "campaign.signoff_withdrawn"
	ActionCampaignCompletionPolicyChanged Action = "campaign.completion_policy_changed"
	// The lead turned AI assistants (MCP) off or back on for a campaign.
	ActionCampaignAIAccessChanged Action = "campaign.ai_access_changed"
	// Test credentials vault and ticket links.
	ActionCampaignSecretCreated  Action = "campaign.secret_created"
	ActionCampaignSecretRevealed Action = "campaign.secret_revealed"
	ActionCampaignSecretDeleted  Action = "campaign.secret_deleted"
	ActionCampaignLinksChanged   Action = "campaign.links_changed"
	ActionCampaignTicketsCreated Action = "campaign.tickets_created"

	// Remediation campaign actions (Mobilization). Distinct from the pentest
	// campaign.* actions above: a different resource with its own lifecycle.
	ActionRemediationCampaignCreated       Action = "remediation_campaign.created"
	ActionRemediationCampaignUpdated       Action = "remediation_campaign.updated"
	ActionRemediationCampaignStatusChanged Action = "remediation_campaign.status_changed"
	ActionRemediationCampaignDeleted       Action = "remediation_campaign.deleted"
	// ActionRemediationCampaignMigrated: written once per campaign by the
	// migration that turned what a campaign tracked into its tasks.
	ActionRemediationCampaignMigrated Action = "remediation_campaign.migrated"
	// ActionRemediationCampaignEpicDone: the campaign's Jira epic reached a
	// done status; the metadata says whether a fix was claimed for its tasks.
	ActionRemediationCampaignEpicDone Action = "remediation_campaign.epic_done"

	// Scan config actions
	ActionScanConfigCreated   Action = "scan_config.created"
	ActionScanConfigUpdated   Action = "scan_config.updated"
	ActionScanConfigDeleted   Action = "scan_config.deleted"
	ActionScanConfigTriggered Action = "scan_config.triggered"
	ActionScanConfigPaused    Action = "scan_config.paused"
	ActionScanConfigActivated Action = "scan_config.activated"
	ActionScanConfigDisabled  Action = "scan_config.disabled"
	ActionScanConfigExported  Action = "scan_config.exported"
	ActionScanConfigImported  Action = "scan_config.imported"
	// ActionScanConfigOwnerTaken: an administrator became the owner of a
	// scan whose owner was missing or no longer an active member.
	ActionScanConfigOwnerTaken Action = "scan_config.owner_taken"
	// ActionScanConfigManagedCreated: the platform created a managed scan
	// (continuous coverage, automatic enrichment) for a tenant.
	ActionScanConfigManagedCreated Action = "scan_config.managed_created"

	// Scan profile actions
	ActionScanProfileCreated            Action = "scan_profile.created"
	ActionScanProfileUpdated            Action = "scan_profile.updated"
	ActionScanProfileDeleted            Action = "scan_profile.deleted"
	ActionScanProfileDefaultSet         Action = "scan_profile.default_set"
	ActionScanProfileCloned             Action = "scan_profile.cloned"
	ActionScanProfileQualityGateUpdated Action = "scan_profile.quality_gate_updated"

	// Sensor command actions (made by a user through the API; the sensor's own
	// poll/ack/complete traffic is not audited here)
	ActionCommandCreated  Action = "command.created"
	ActionCommandCanceled Action = "command.canceled"
	ActionCommandDeleted  Action = "command.deleted"

	// Security events
	ActionSecurityValidationFailed  Action = "security.validation_failed"
	ActionSecurityCrossTenantAccess Action = "security.cross_tenant_access"

	// Workflow actions
	ActionWorkflowCreated     Action = "workflow.created"
	ActionWorkflowUpdated     Action = "workflow.updated"
	ActionWorkflowDeleted     Action = "workflow.deleted"
	ActionWorkflowActivated   Action = "workflow.activated"
	ActionWorkflowDeactivated Action = "workflow.deactivated"
	// Versions and go-live (RFC-125).
	ActionWorkflowPublished        Action = "workflow.published"
	ActionWorkflowPublishRequested Action = "workflow.publish_requested"
	ActionWorkflowVersionApproved  Action = "workflow.version_approved"
	ActionWorkflowRolledBack       Action = "workflow.rolled_back"
	ActionWorkflowModeChanged      Action = "workflow.mode_changed"
	ActionWorkflowRunTriggered     Action = "workflow_run.triggered"
	ActionWorkflowRunCompleted     Action = "workflow_run.completed"
	ActionWorkflowRunFailed        Action = "workflow_run.failed"
	ActionWorkflowRunCanceled      Action = "workflow_run.canceled"
	ActionWorkflowRunPaused        Action = "workflow_run.paused"
	ActionWorkflowRunResumed       Action = "workflow_run.resumed"

	// Rule actions
	ActionRuleSourceCreated   Action = "rule_source.created"
	ActionRuleSourceUpdated   Action = "rule_source.updated"
	ActionRuleSourceDeleted   Action = "rule_source.deleted"
	ActionRuleOverrideCreated Action = "rule_override.created"
	ActionRuleOverrideUpdated Action = "rule_override.updated"
	ActionRuleOverrideDeleted Action = "rule_override.deleted"

	// Ingest actions (sensor upload)
	ActionIngestStarted        Action = "ingest.started"
	ActionIngestCompleted      Action = "ingest.completed"
	ActionIngestFailed         Action = "ingest.failed"
	ActionIngestPartialSuccess Action = "ingest.partial_success"
	// Coverage-scoped auto-resolve of non-repository findings: what a dry
	// run (or a run held by the blinding guard) would have closed, and what
	// an enforcing run closed.
	ActionIngestCoverageAutoResolveDryRun Action = "ingest.coverage_auto_resolve_dry_run"
	ActionIngestCoverageAutoResolved      Action = "ingest.coverage_auto_resolved"
	// Source-asserted resolve (RFC-047): what a dry run would have closed
	// because the source (Tenable.sc) reported it mitigated, and what an
	// enforcing run closed.
	ActionIngestSourceResolveDryRun Action = "ingest.source_resolve_dry_run"
	ActionIngestSourceResolved      Action = "ingest.source_resolved"
	// VEX not_affected statements (CTIS 1.4): what a dry run would have
	// closed, and what an enforcing run closed.
	ActionIngestVEXDryRun  Action = "ingest.vex_dry_run"
	ActionIngestVEXApplied Action = "ingest.vex_applied"

	// AI Triage actions
	ActionAITriageRequested       Action = "ai_triage.requested"
	ActionAITriageStarted         Action = "ai_triage.started"
	ActionAITriageCompleted       Action = "ai_triage.completed"
	ActionAITriageFailed          Action = "ai_triage.failed"
	ActionAITriageBulk            Action = "ai_triage.bulk_requested"
	ActionAITriageRateLimit       Action = "ai_triage.rate_limited"
	ActionAITriageTokenLimit      Action = "ai_triage.token_limit_exceeded"
	ActionAITriageNeedsReview     Action = "ai_triage.needs_review"     // validator flagged output
	ActionAITriageBudgetExhausted Action = "ai_triage.budget_exhausted" // tenant hit monthly token ceiling
	ActionAITriageCanceled        Action = "ai_triage.canceled"         // a waiting request was taken back
	ActionAITriageLooked          Action = "ai_triage.answer_looked"    // a person looked at an answer and left the finding as it is
	ActionAIQueuePaused           Action = "ai_triage.queue_paused"     // an administrator stopped the AI work
	ActionAIQueueContinued        Action = "ai_triage.queue_continued"

	// An AI check of many findings, and what people do with it.
	ActionAICheckCreated   Action = "ai_check.created"
	ActionAICheckStarted   Action = "ai_check.started" // the trial
	ActionAICheckRun       Action = "ai_check.run"     // the rest
	ActionAICheckChanged   Action = "ai_check.changed" // level, limit or hours
	ActionAICheckPaused    Action = "ai_check.paused"
	ActionAICheckContinued Action = "ai_check.continued"
	ActionAICheckStopped   Action = "ai_check.stopped"
	ActionAICheckTakenOver Action = "ai_check.taken_over"
	ActionAICheckFinished  Action = "ai_check.finished" // every question has ended
	ActionAICheckDecided   Action = "ai_check.decided"

	// MCP actions — read-only Model Context Protocol tool invocations by an
	// `oct_` API key. Every tools/call is audited (success and error alike).
	ActionMCPToolCalled Action = "mcp.tool_called"
	// ActionAssistantToolCalled records one read tool call the in-product
	// assistant made on the signed-in person's own session (same registry and
	// gates as an MCP call; success, refusal and error alike).
	ActionAssistantToolCalled Action = "assistant.tool_called"
	// ActionMCPPromptGotten records a prompts/get: an AI client pulled a report
	// section template pre-filled with campaign/finding context. Audited because
	// it reads the same gated pentest data a tools/call does.
	ActionMCPPromptGotten Action = "mcp.prompt_gotten"

	// ActionMCPKeyRefused records an API key of this organization presented
	// at another organization's own MCP address.
	ActionMCPKeyRefused Action = "mcp.key_refused"

	// ActionAuditChainRebaselined records an admin re-signing the tenant's
	// tamper-evident audit hash-chain (POST /audit-logs/rebaseline). The
	// overwritten hashes are archived in audit_chain_rebaseline_entries.
	ActionAuditChainRebaselined Action = "audit.chain_rebaselined"

	// ActionAuditLogExported records an administrator downloading the
	// organization's audit log (CSV or JSON lines).
	ActionAuditLogExported Action = "audit_log.exported"
)

// String returns the string representation of the action.
func (a Action) String() string {
	return string(a)
}

// IsValid checks if the action is a known action type.
func (a Action) IsValid() bool {
	switch a {
	case ActionUserCreated, ActionUserUpdated, ActionUserDeleted,
		ActionExplorationLeadOpened, ActionExplorationLeadApproved, ActionExplorationLeadDismissed,
		ActionExplorationLeadState, ActionExplorationLeadVerdict,
		ActionUserSuspended, ActionUserActivated, ActionUserDeactivated,
		ActionUserLogin, ActionUserLogout,
		ActionTenantCreated, ActionTenantUpdated, ActionTenantDeleted, ActionTenantSettingsUpdated, ActionTenantModulesUpdated,
		ActionTenantRiskScoringUpdated, ActionTenantRiskScoresRecalculated, ActionTenantAssetSourceUpdated,
		ActionTenantAssetLifecycleUpdated, ActionTenantRetestUpdated, ActionTenantClosureUpdated, ActionTenantEvidenceUpdated, ActionTenantCredentialSettingsUpdated, ActionTenantVulnMatchingUpdated, ActionTenantCyclePolicyUpdated,
		ActionCTEMCycleCloseOverridden,
		ActionTenantSharedSensorsUpdated,
		ActionTenantIdleReminded, ActionTenantIdleReadOnly, ActionTenantIdleFinalWarning,
		ActionTenantIdleDeletionDue, ActionTenantIdleReactivated, ActionTenantIdlePolicyChanged,
		ActionTenantSuspended, ActionTenantUnsuspended,
		ActionTenantDeletionScheduled, ActionTenantDeletionCancelled,
		ActionAssetLifecycleRun, ActionAssetLivenessApplied, ActionAssetMarkedStale, ActionAssetReactivated,
		ActionAssetProviderAddressesMoved, ActionAssetProviderAddressesRestored,
		ActionAssetLifecycleSnoozed, ActionAssetLifecycleUnsnoozed, ActionAssetAttributionDecided,
		ActionAssetAttributionAutoConfirmed, ActionAssetAttributionChildrenLinked, ActionScopeSettingsUpdated,
		ActionScopeTargetApproved, ActionScopeTargetRejected,
		ActionBountyProgramImported, ActionBountyProgramTermsAccepted, ActionBountyProgramScopeReplaced,
		ActionBountyProgramPaused, ActionBountyProgramResumed, ActionBountyProgramEnded,
		ActionBountyProgramSourceSet, ActionBountyProgramSynced, ActionBountyProgramViewed, ActionBountyProgramSubscribed,
		ActionBountyProgramChannelAttached, ActionBountyProgramChannelDetached, ActionBountyProgramOrgChannelsChanged,
		ActionScopeLetterUploaded, ActionScopeLetterRevoked,
		ActionScopeTargetSelfApproved, ActionScopeTargetApproversReminded,
		ActionScopeTargetAttested, ActionScopeTargetAttestationRequested, ActionScopeTargetT2Downgraded,
		ActionAssetCreateMerged, ActionAssetGovernedTagsChanged,
		ActionAssetCreated, ActionAssetUpdated, ActionAssetDeleted, ActionAssetRestored, ActionAssetStatusChanged,
		ActionAssetBulkStatusChanged, ActionAssetBulkTagsChanged, ActionAssetKeptHidden, ActionAssetCrownJewelChanged, ActionAssetImported, ActionAssetRenamed,
		ActionMemberAdded, ActionMemberRemoved, ActionMemberRoleChanged, ActionOwnerRoleDriftRemoved,
		ActionMemberSuspended, ActionMemberReactivated, ActionMemberOffboarded, ActionMemberDataErased,
		ActionAccountDeletionRequested, ActionAccountDeletionCanceled, ActionAccountErased, ActionMemberLeft,
		ActionMemberAccessChanged,
		ActionAccessReviewStarted, ActionAccessReviewDecided, ActionAccessReviewFinished, ActionAccessReviewExported,
		ActionMemberOwnershipTransferRequested, ActionMemberOwnershipTransferred,
		ActionMemberOwnershipTransferCanceled, ActionMemberOwnershipTransferDeclined,
		ActionMemberOwnershipTransferExpired,
		ActionMemberOwnerInvitationSent, ActionMemberOwnerInvitationResent, ActionMemberOwnerInvitationCanceled,
		ActionMemberOwnerInvitationAccepted, ActionMemberOwnerInvitationDeclined,
		ActionInvitationCreated, ActionInvitationAccepted, ActionInvitationDeleted, ActionInvitationExpired,
		ActionRepositoryCreated, ActionRepositoryUpdated, ActionRepositoryDeleted, ActionRepositoryArchived,
		ActionComponentCreated, ActionComponentUpdated, ActionComponentDeleted,
		ActionVulnerabilityCreated, ActionVulnerabilityUpdated, ActionVulnerabilityDeleted,
		ActionFindingCreated, ActionFindingUpdated, ActionFindingDeleted, ActionFindingStatusChanged,
		ActionFindingTriaged, ActionFindingVerified, ActionFindingAssigned, ActionFindingUnassigned, ActionFindingReviewerSet, ActionFindingReviewerCleared, ActionFindingCommented, ActionFindingBulkUpdated,
		ActionFindingClosureConfirmed, ActionFindingClosureDismissed, ActionFindingAutoCloseReopened, ActionFindingKeepOpenEnded,
		ActionFindingEvidenceAdded, ActionFindingEvidenceDeleted, ActionFindingEvidenceUpdated, ActionFindingProofOverridden, ActionFindingRemediationStepAdded,
		ActionFindingTicketLinked, ActionFindingTicketUnlinked,
		ActionFindingRetestRequested, ActionFindingEvidenceRevealed, ActionFindingVerificationChecklistUpdated, ActionFindingClassified, ActionFindingTagsChanged,
		ActionFindingRetestCheckSaved, ActionFindingRetestCheckRemoved, ActionFindingRetestCheckApproved,
		ActionFindingCommentReactionRemoved, ActionFindingCommentEdited, ActionFindingCommentDeleted, ActionFindingDuplicateMarked, ActionFindingLocationChanged, ActionFindingIssueUnlinked, ActionFindingBountyReportChanged,
		ActionFindingsRefingerprinted, ActionFindingsReclassified, ActionFindingsOpenWorkRecounted, ActionAssetsMerged, ActionFindingSLACorrected, ActionWebEndpointsBackfilled,
		ActionFindingSeverityChanged, ActionFindingSeverityRequested, ActionFindingSeverityRequestClosed,
		ActionBranchCreated, ActionBranchUpdated, ActionBranchDeleted, ActionBranchScanned, ActionBranchSetDefault,
		ActionSLAPolicyCreated, ActionSLAPolicyUpdated, ActionSLAPolicyDeleted,
		ActionSavedViewCreated, ActionSavedViewUpdated, ActionSavedViewDeleted,
		ActionScanStarted, ActionScanCompleted, ActionScanFailed,
		ActionOrganizationEntered, ActionOrganizationEntryRefused,
		ActionAuthLogin, ActionAuthLogout, ActionAuthRegister, ActionAuthFailed, ActionPermissionDenied, ActionTokenRevoked,
		ActionAuthMFAEnabled, ActionAuthMFADisabled, ActionAuthMFAReset, ActionAuthMFAFailed, ActionAuthMFARecoveryCodeUsed,
		ActionAuthMFARecoveryCodesRegenerated, ActionAuthMFAReplaced, ActionAuthSetupCodeRequested, ActionPlatformUserSetupCodeIssued, ActionAuthSessionRevoked, ActionAuthPasswordChanged,
		ActionAuthStepUp, ActionAuthStepUpFailed, ActionAuthIdentityLinked, ActionAuthIdentityUnlinked,
		ActionSettingsUpdated, ActionDataExported, ActionDataImported,
		ActionSensorCreated, ActionSensorUpdated, ActionSensorDeleted,
		ActionSensorActivated, ActionSensorDeactivated, ActionSensorPaused, ActionSensorResumed, ActionSensorRevoked,
		ActionSensorKeyRegenerated, ActionSensorConnected, ActionSensorDisconnected, ActionSensorKeyRenewed,
		ActionSensorKeyRenewalRefused, ActionSensorIdentityCloned, ActionSensorJobRefusedByLocalPolicy, ActionSensorOptInChanged,
		ActionSensorContentRefreshRequested, ActionSensorContentPolicyUpdated, ActionSensorCommandsReleased,
		ActionSensorResultsQuarantined, ActionSensorResultsAccepted, ActionSensorResultsDiscarded,
		ActionSensorResultPolicyUpdated, ActionSensorResultsOutsideJob, ActionSensorResultAutoAccepted,
		ActionSensorResultContractMismatch, ActionSensorLateResultsApplied,
		ActionSensorPairingExpected, ActionSensorPairingApproved, ActionSensorPairingDenied, ActionSensorPairingCompleted, ActionSensorPairingSuperseded, ActionSensorPairingLookupLocked, ActionSensorPairingCodeRefused,
		ActionSensorRepaired, ActionSensorKeyRevoked, ActionSensorIdentityPolicySet, ActionSensorKeyBound, ActionSensorKeyBindRefused,
		ActionSensorEnrollmentTokenCreated, ActionSensorEnrollmentTokenRevoked, ActionSensorEnrolled, ActionSensorEnrollmentRefused,
		ActionSensorGrantChanged, ActionSensorClaimRefusedGrant, ActionSensorCredentialRefused, ActionSensorPushRefusedGrant,
		ActionIntegrationSyncRequested,
		ActionIntegrationScopePulled,
		ActionScanZoneCreated, ActionScanZoneUpdated, ActionScanZoneDeleted,
		ActionScanZoneSensorAssigned, ActionScanZoneSensorUnassigned,
		ActionProxyPoolCreated, ActionProxyPoolUpdated, ActionProxyPoolDeleted, ActionProxyPoolEndpointsChanged,
		ActionProxyPoolCredentialsChanged, ActionProxyPoolEndpointUpdated, ActionProxyPoolEndpointQuarantine,
		ActionProxyPoolTestRequested, ActionProxyPoolTested,
		ActionWordlistCreated, ActionWordlistUpdated, ActionWordlistDeleted,
		ActionContentRuleCreated, ActionContentRuleUpdated, ActionContentRuleDeleted,
		ActionSensorNetworkPathChanged,
		ActionAPIKeyCreated, ActionAPIKeyRevoked, ActionAPIKeyDeleted,
		ActionCredentialCreated, ActionCredentialUpdated, ActionCredentialDeleted, ActionCredentialAccessed,
		ActionCredentialRevealed,
		ActionTemplateSourceCredentialAttached, ActionTemplateSourceCredentialDetached,
		ActionGroupCreated, ActionGroupUpdated, ActionGroupDeleted,
		ActionSSOSAMLConfigUpdated, ActionSSOSAMLConfigDeleted,
		ActionSSOIdentityProviderCreated, ActionSSOIdentityProviderUpdated, ActionSSOIdentityProviderDeleted,
		ActionSSOVerifiedDomainAdded, ActionSSOVerifiedDomainVerified, ActionSSOVerifiedDomainDeleted,
		ActionSSOBreakGlassUsed,
		ActionSSOVerifiedDomainJITChanged, ActionSSOVerifiedDomainSignupPolicyChanged,
		ActionMemberJoinedByDomain, ActionJoinRequestCreated, ActionJoinRequestApproved, ActionJoinRequestRejected,
		ActionSSOChangeRequested, ActionSSOChangeApproved, ActionSSOChangeRejected, ActionSSOOwnerSetupChanged,
		ActionSSOConnectionTurnedOff, ActionSSOLocked, ActionSSOUnlocked,
		ActionSSOTrustRequested, ActionSSOTrustAccepted, ActionSSOTrustUpdated, ActionSSOTrustRevoked,
		ActionSSODraftSaved, ActionSSODraftTested, ActionSSODraftSentBack, ActionSSODraftDiscarded,
		ActionSCIMGroupMappingsUpdated,
		ActionCapabilityCreated, ActionCapabilityUpdated, ActionCapabilityDeleted,
		ActionToolCreated, ActionToolUpdated, ActionToolDeleted, ActionToolCapabilitiesSet,
		ActionToolActivated, ActionToolDeactivated, ActionToolConfigUpdated, ActionToolConfigDeleted,
		ActionScopeTargetCreated, ActionScopeTargetUpdated, ActionScopeTargetDeleted,
		ActionScopeTargetActivated, ActionScopeTargetDeactivated, ActionScopeTargetReplaced, ActionScopeProviderMoved, ActionScopeProviderKept,
		ActionScopeExclusionCreated, ActionScopeExclusionUpdated, ActionScopeExclusionDeleted,
		ActionScopeExclusionActivated, ActionScopeExclusionDeactivated,
		ActionScopeExclusionApproved, ActionScopeExclusionRejected,
		ActionScopeEffectsApplied, ActionAssetOutOfScope, ActionAssetBackInScope,
		ActionExposureDispositionRequested, ActionExposureDispositionApproved, ActionExposureDispositionSelfApproved, ActionExposureDispositionRejected,
		ActionExposureDispositionSelfApprovalRefused, ActionExposureDispositionDecidedAlone, ActionExposureSeverityChanged,
		ActionSuppressionRuleCreated, ActionSuppressionRuleUpdated, ActionSuppressionRuleRejected, ActionSuppressionRuleExpired,
		ActionSuppressionRuleApproved, ActionSuppressionRuleSelfApproved, ActionSuppressionRuleSelfApprovalRefused,
		ActionSuppressionRuleReviewed, ActionSuppressionRuleSigned, ActionSuppressionRuleApprovalRefused, ActionSuppressionRuleDeleted,
		ActionReportScheduleCreated, ActionReportScheduleActivated, ActionReportScheduleDeleted, ActionReportScheduleDeactivated,
		ActionEASMSeedCreated, ActionEASMSeedUpdated, ActionEASMSeedDeleted,
		ActionScannerTemplateCreated, ActionScannerTemplateUpdated,
		ActionScannerTemplateDeprecated, ActionScannerTemplateDeleted, ActionScannerTemplateApproved,
		ActionAssetAssigned, ActionAssetUnassigned, ActionAssetOwnershipUpdated,
		ActionAssetAccessGranted, ActionAssetAccessRevoked,
		ActionAssetGroupRuleChanged, ActionAssetGroupRuleWidened,
		ActionPermissionSetCreated, ActionPermissionSetUpdated, ActionPermissionSetDeleted,
		ActionPermissionSetAssigned, ActionPermissionSetUnassigned,
		ActionPermissionGranted, ActionPermissionRevoked,
		ActionRoleCreated, ActionRoleUpdated, ActionRoleDeleted,
		ActionRoleAssigned, ActionRoleUnassigned, ActionUserRolesUpdated,
		ActionScanWorkflowCreated, ActionScanWorkflowUpdated, ActionScanWorkflowDeleted,
		ActionScanWorkflowActivated, ActionScanWorkflowDeactivated,
		ActionScanWorkflowStepCreated, ActionScanWorkflowStepUpdated, ActionScanWorkflowStepDeleted,
		ActionScanRunTriggered, ActionScanRunCompleted, ActionScanRunPartial, ActionScanRunFailed, ActionScanRunCanceled,
		ActionScanConfigCreated, ActionScanConfigUpdated, ActionScanConfigDeleted, ActionScanConfigTriggered,
		ActionScanConfigPaused, ActionScanConfigActivated, ActionScanConfigDisabled,
		ActionScanConfigExported, ActionScanConfigImported, ActionScanConfigOwnerTaken, ActionScanConfigManagedCreated,
		ActionScanProfileCreated, ActionScanProfileUpdated, ActionScanProfileDeleted,
		ActionScanProfileDefaultSet, ActionScanProfileCloned, ActionScanProfileQualityGateUpdated,
		ActionCommandCreated, ActionCommandCanceled, ActionCommandDeleted,
		ActionSecurityValidationFailed, ActionSecurityCrossTenantAccess,
		ActionWorkflowCreated, ActionWorkflowUpdated, ActionWorkflowDeleted,
		ActionWorkflowActivated, ActionWorkflowDeactivated,
		ActionWorkflowPublished, ActionWorkflowPublishRequested, ActionWorkflowVersionApproved,
		ActionWorkflowRolledBack, ActionWorkflowModeChanged,
		ActionWorkflowRunTriggered, ActionWorkflowRunCompleted, ActionWorkflowRunFailed, ActionWorkflowRunCanceled,
		ActionWorkflowRunPaused, ActionWorkflowRunResumed,
		ActionRuleSourceCreated, ActionRuleSourceUpdated, ActionRuleSourceDeleted,
		ActionRuleOverrideCreated, ActionRuleOverrideUpdated, ActionRuleOverrideDeleted,
		ActionIngestStarted, ActionIngestCompleted, ActionIngestFailed, ActionIngestPartialSuccess,
		ActionIngestCoverageAutoResolveDryRun, ActionIngestCoverageAutoResolved,
		ActionIngestSourceResolveDryRun, ActionIngestSourceResolved,
		ActionIngestVEXDryRun, ActionIngestVEXApplied,
		ActionAITriageRequested, ActionAITriageStarted, ActionAITriageCompleted, ActionAITriageFailed,
		ActionAITriageBulk, ActionAITriageRateLimit, ActionAITriageTokenLimit, ActionAITriageNeedsReview,
		ActionAITriageBudgetExhausted, ActionAITriageCanceled, ActionAITriageLooked, ActionAIQueuePaused, ActionAIQueueContinued,
		ActionAICheckCreated, ActionAICheckStarted, ActionAICheckRun, ActionAICheckChanged, ActionAICheckPaused,
		ActionAICheckContinued, ActionAICheckStopped, ActionAICheckTakenOver, ActionAICheckFinished, ActionAICheckDecided,
		ActionCampaignCreated, ActionCampaignUpdated, ActionCampaignStatusChanged, ActionCampaignDeleted,
		ActionCampaignMemberAdded, ActionCampaignMemberRemoved, ActionCampaignMemberRoleChanged,
		ActionCampaignGroupAdded, ActionCampaignGroupRemoved, ActionCampaignGroupRoleChanged,
		ActionCampaignSignedOff, ActionCampaignSignoffWithdrawn, ActionCampaignCompletionPolicyChanged,
		ActionCampaignSecretCreated, ActionCampaignSecretRevealed, ActionCampaignSecretDeleted,
		ActionCampaignLinksChanged, ActionCampaignTicketsCreated, ActionCampaignAIAccessChanged,
		ActionRemediationCampaignCreated, ActionRemediationCampaignUpdated,
		ActionRemediationCampaignStatusChanged, ActionRemediationCampaignDeleted, ActionRemediationCampaignMigrated,
		ActionRemediationCampaignEpicDone,
		ActionMCPToolCalled, ActionMCPPromptGotten, ActionMCPKeyRefused, ActionAssistantToolCalled,
		ActionAuditChainRebaselined, ActionAuditLogExported:
		return true
	}
	return isConfigAction(a) || isRegisteredAction(a)
}

// Category returns the category of the action (e.g., "user", "tenant").
func (a Action) Category() string {
	switch a.Canonical() {
	case ActionUserCreated, ActionUserUpdated, ActionUserDeleted,
		ActionUserSuspended, ActionUserActivated, ActionUserDeactivated,
		ActionUserLogin, ActionUserLogout:
		return "user"
	case ActionTenantCreated, ActionTenantUpdated, ActionTenantDeleted, ActionTenantSettingsUpdated, ActionTenantModulesUpdated,
		ActionTenantRiskScoringUpdated, ActionTenantRiskScoresRecalculated:
		return "tenant"
	case ActionMemberAdded, ActionMemberRemoved, ActionMemberRoleChanged, ActionOwnerRoleDriftRemoved,
		ActionMemberSuspended, ActionMemberReactivated, ActionMemberOffboarded, ActionMemberDataErased,
		ActionMemberAccessChanged,
		ActionAccessReviewStarted, ActionAccessReviewDecided, ActionAccessReviewFinished, ActionAccessReviewExported,
		ActionMemberOwnershipTransferRequested, ActionMemberOwnershipTransferred,
		ActionMemberOwnershipTransferCanceled, ActionMemberOwnershipTransferDeclined,
		ActionMemberOwnershipTransferExpired,
		ActionMemberOwnerInvitationSent, ActionMemberOwnerInvitationResent, ActionMemberOwnerInvitationCanceled,
		ActionMemberOwnerInvitationAccepted, ActionMemberOwnerInvitationDeclined:
		return "member"
	case ActionInvitationCreated, ActionInvitationAccepted, ActionInvitationDeleted, ActionInvitationExpired:
		return "invitation"
	case ActionRepositoryCreated, ActionRepositoryUpdated, ActionRepositoryDeleted, ActionRepositoryArchived:
		return "repository"
	case ActionBranchCreated, ActionBranchUpdated, ActionBranchDeleted, ActionBranchScanned, ActionBranchSetDefault:
		return "branch"
	case ActionComponentCreated, ActionComponentUpdated, ActionComponentDeleted:
		return "component"
	case ActionVulnerabilityCreated, ActionVulnerabilityUpdated, ActionVulnerabilityDeleted:
		return "vulnerability"
	case ActionFindingCreated, ActionFindingUpdated, ActionFindingDeleted, ActionFindingStatusChanged,
		ActionFindingTriaged, ActionFindingVerified, ActionFindingAssigned, ActionFindingUnassigned, ActionFindingReviewerSet, ActionFindingReviewerCleared, ActionFindingCommented, ActionFindingBulkUpdated,
		ActionFindingClosureConfirmed, ActionFindingClosureDismissed, ActionFindingAutoCloseReopened, ActionFindingKeepOpenEnded,
		ActionFindingEvidenceAdded, ActionFindingEvidenceDeleted, ActionFindingEvidenceUpdated, ActionFindingProofOverridden, ActionFindingRemediationStepAdded,
		ActionFindingTicketLinked, ActionFindingTicketUnlinked,
		ActionFindingRetestRequested, ActionFindingEvidenceRevealed, ActionFindingVerificationChecklistUpdated, ActionFindingClassified, ActionFindingTagsChanged, ActionFindingCommentReactionRemoved, ActionFindingCommentEdited, ActionFindingCommentDeleted, ActionFindingDuplicateMarked, ActionFindingLocationChanged, ActionFindingIssueUnlinked, ActionFindingBountyReportChanged,
		ActionFindingRetestCheckSaved, ActionFindingRetestCheckRemoved, ActionFindingRetestCheckApproved,
		ActionFindingsRefingerprinted, ActionFindingsReclassified, ActionFindingsOpenWorkRecounted,
		ActionFindingSeverityChanged, ActionFindingSeverityRequested, ActionFindingSeverityRequestClosed:
		return "finding"
	case ActionSavedViewCreated, ActionSavedViewUpdated, ActionSavedViewDeleted:
		return "saved_view"
	case ActionSLAPolicyCreated, ActionSLAPolicyUpdated, ActionSLAPolicyDeleted:
		return "sla_policy"
	case ActionScanStarted, ActionScanCompleted, ActionScanFailed:
		return "scan"
	case ActionOrganizationEntered, ActionOrganizationEntryRefused,
		ActionAuthLogin, ActionAuthLogout, ActionAuthRegister, ActionAuthFailed, ActionPermissionDenied, ActionTokenRevoked,
		ActionAuthMFAEnabled, ActionAuthMFADisabled, ActionAuthMFAReset, ActionAuthMFAFailed, ActionAuthMFARecoveryCodeUsed,
		ActionAuthMFARecoveryCodesRegenerated, ActionAuthMFAReplaced, ActionAuthSetupCodeRequested, ActionPlatformUserSetupCodeIssued, ActionAuthSessionRevoked, ActionAuthPasswordChanged,
		ActionAuthStepUp, ActionAuthStepUpFailed, ActionAuthIdentityLinked, ActionAuthIdentityUnlinked:
		return "security"
	case ActionSettingsUpdated:
		return "settings"
	case ActionDataExported, ActionDataImported:
		return "data"
	case ActionSensorCreated, ActionSensorUpdated, ActionSensorDeleted,
		ActionSensorActivated, ActionSensorDeactivated, ActionSensorPaused, ActionSensorResumed, ActionSensorRevoked,
		ActionSensorKeyRegenerated, ActionSensorConnected, ActionSensorDisconnected, ActionSensorKeyRenewed,
		ActionSensorKeyRenewalRefused, ActionSensorIdentityCloned, ActionSensorJobRefusedByLocalPolicy, ActionSensorOptInChanged,
		ActionSensorContentRefreshRequested, ActionSensorContentPolicyUpdated, ActionSensorCommandsReleased,
		ActionSensorResultsQuarantined, ActionSensorResultsAccepted, ActionSensorResultsDiscarded,
		ActionSensorResultPolicyUpdated,
		ActionSensorPairingExpected, ActionSensorPairingApproved, ActionSensorPairingDenied, ActionSensorPairingCompleted, ActionSensorPairingSuperseded, ActionSensorPairingLookupLocked, ActionSensorPairingCodeRefused,
		ActionSensorRepaired, ActionSensorKeyRevoked, ActionSensorIdentityPolicySet, ActionSensorKeyBound, ActionSensorKeyBindRefused,
		ActionSensorEnrollmentTokenCreated, ActionSensorEnrollmentTokenRevoked, ActionSensorEnrolled, ActionSensorEnrollmentRefused,
		ActionSensorGrantChanged, ActionSensorClaimRefusedGrant, ActionSensorCredentialRefused, ActionSensorPushRefusedGrant:
		return "sensor"
	case ActionScanZoneCreated, ActionScanZoneUpdated, ActionScanZoneDeleted,
		ActionScanZoneSensorAssigned, ActionScanZoneSensorUnassigned:
		return "scan_zone"
	case ActionProxyPoolCreated, ActionProxyPoolUpdated, ActionProxyPoolDeleted, ActionProxyPoolEndpointsChanged,
		ActionProxyPoolCredentialsChanged, ActionProxyPoolEndpointUpdated, ActionProxyPoolEndpointQuarantine,
		ActionProxyPoolTestRequested, ActionProxyPoolTested:
		return "proxy_pool"
	case ActionWordlistCreated, ActionWordlistUpdated, ActionWordlistDeleted:
		return "wordlist"
	case ActionContentRuleCreated, ActionContentRuleUpdated, ActionContentRuleDeleted:
		return "content_rule"
	case ActionSensorNetworkPathChanged:
		return "sensor"
	case ActionIntegrationSyncRequested, ActionIntegrationScopePulled:
		return "integration"
	case ActionAPIKeyCreated, ActionAPIKeyRevoked, ActionAPIKeyDeleted:
		return "api_key"
	case ActionCapabilityCreated, ActionCapabilityUpdated, ActionCapabilityDeleted:
		return "capability"
	case ActionToolCreated, ActionToolUpdated, ActionToolDeleted, ActionToolCapabilitiesSet,
		ActionToolActivated, ActionToolDeactivated, ActionToolConfigUpdated, ActionToolConfigDeleted:
		return "tool"
	case ActionScopeTargetCreated, ActionScopeTargetUpdated, ActionScopeTargetDeleted,
		ActionScopeTargetActivated, ActionScopeTargetDeactivated, ActionScopeTargetReplaced, ActionScopeProviderMoved, ActionScopeProviderKept,
		ActionScopeTargetSelfApproved, ActionScopeTargetApproversReminded,
		ActionScopeTargetAttested, ActionScopeTargetAttestationRequested, ActionScopeTargetT2Downgraded,
		ActionScopeExclusionCreated, ActionScopeExclusionUpdated, ActionScopeExclusionDeleted,
		ActionScopeExclusionActivated, ActionScopeExclusionDeactivated,
		ActionScopeExclusionApproved, ActionScopeExclusionRejected,
		ActionScopeEffectsApplied, ActionAssetOutOfScope, ActionAssetBackInScope,
		ActionEASMSeedCreated, ActionEASMSeedUpdated, ActionEASMSeedDeleted:
		return "scope"
	case ActionSuppressionRuleCreated, ActionSuppressionRuleUpdated, ActionSuppressionRuleRejected, ActionSuppressionRuleExpired,
		ActionSuppressionRuleApproved, ActionSuppressionRuleSelfApproved, ActionSuppressionRuleSelfApprovalRefused:
		return "suppression"
	case ActionSuppressionRuleReviewed, ActionSuppressionRuleSigned, ActionSuppressionRuleApprovalRefused, ActionSuppressionRuleDeleted:
		return "suppression"
	case ActionExposureDispositionRequested, ActionExposureDispositionApproved, ActionExposureDispositionSelfApproved, ActionExposureDispositionRejected,
		ActionExposureDispositionSelfApprovalRefused, ActionExposureDispositionDecidedAlone, ActionExposureSeverityChanged:
		return "exposure"
	case ActionReportScheduleCreated, ActionReportScheduleActivated, ActionReportScheduleDeleted, ActionReportScheduleDeactivated:
		return "report_schedule"
	case ActionScannerTemplateCreated, ActionScannerTemplateUpdated,
		ActionScannerTemplateDeprecated, ActionScannerTemplateDeleted, ActionScannerTemplateApproved:
		return "scanner_template"
	case ActionRuleSourceCreated, ActionRuleSourceUpdated, ActionRuleSourceDeleted,
		ActionRuleOverrideCreated, ActionRuleOverrideUpdated, ActionRuleOverrideDeleted:
		return "rule"
	case ActionIngestStarted, ActionIngestCompleted, ActionIngestFailed, ActionIngestPartialSuccess,
		ActionIngestCoverageAutoResolveDryRun, ActionIngestCoverageAutoResolved,
		ActionIngestSourceResolveDryRun, ActionIngestSourceResolved,
		ActionIngestVEXDryRun, ActionIngestVEXApplied:
		return "ingest"
	case ActionAITriageRequested, ActionAITriageStarted, ActionAITriageCompleted, ActionAITriageFailed,
		ActionAITriageBulk, ActionAITriageRateLimit, ActionAITriageTokenLimit, ActionAITriageNeedsReview,
		ActionAITriageBudgetExhausted, ActionAITriageCanceled, ActionAITriageLooked, ActionAIQueuePaused, ActionAIQueueContinued,
		ActionAICheckCreated, ActionAICheckStarted, ActionAICheckRun, ActionAICheckChanged, ActionAICheckPaused,
		ActionAICheckContinued, ActionAICheckStopped, ActionAICheckTakenOver, ActionAICheckFinished, ActionAICheckDecided:
		return "ai_triage"
	case ActionCampaignCreated, ActionCampaignUpdated, ActionCampaignStatusChanged, ActionCampaignDeleted,
		ActionCampaignMemberAdded, ActionCampaignMemberRemoved, ActionCampaignMemberRoleChanged,
		ActionCampaignGroupAdded, ActionCampaignGroupRemoved, ActionCampaignGroupRoleChanged,
		ActionCampaignSignedOff, ActionCampaignSignoffWithdrawn, ActionCampaignCompletionPolicyChanged,
		ActionCampaignSecretCreated, ActionCampaignSecretRevealed, ActionCampaignSecretDeleted,
		ActionCampaignLinksChanged, ActionCampaignTicketsCreated, ActionCampaignAIAccessChanged:
		return "pentest_campaign"
	case ActionRemediationCampaignCreated, ActionRemediationCampaignUpdated,
		ActionRemediationCampaignStatusChanged, ActionRemediationCampaignDeleted, ActionRemediationCampaignMigrated,
		ActionRemediationCampaignEpicDone:
		return "remediation_campaign"
	case ActionMCPToolCalled, ActionMCPPromptGotten, ActionMCPKeyRefused:
		return "mcp"
	case ActionAssistantToolCalled:
		return "assistant"
	case ActionAuditChainRebaselined, ActionAuditLogExported:
		return "audit"
	case ActionSSOSAMLConfigUpdated, ActionSSOSAMLConfigDeleted,
		ActionSSOIdentityProviderCreated, ActionSSOIdentityProviderUpdated, ActionSSOIdentityProviderDeleted,
		ActionSSOVerifiedDomainAdded, ActionSSOVerifiedDomainVerified, ActionSSOVerifiedDomainDeleted,
		ActionSSOVerifiedDomainJITChanged, ActionSSOBreakGlassUsed,
		ActionSSOChangeRequested, ActionSSOChangeApproved, ActionSSOChangeRejected, ActionSSOOwnerSetupChanged,
		ActionSSOConnectionTurnedOff, ActionSSOLocked, ActionSSOUnlocked,
		ActionSSOTrustRequested, ActionSSOTrustAccepted, ActionSSOTrustUpdated, ActionSSOTrustRevoked,
		ActionSSODraftSaved, ActionSSODraftTested, ActionSSODraftSentBack, ActionSSODraftDiscarded,
		ActionSCIMGroupMappingsUpdated:
		return "sso"
	}
	if c, ok := registeredCategory(a); ok {
		return c
	}
	return "unknown"
}

// ResourceType represents the type of resource being acted upon.
type ResourceType string

const (
	ResourceTypeUser         ResourceType = "user"
	ResourceTypeTenant       ResourceType = "tenant"
	ResourceTypeMembership   ResourceType = "membership"
	ResourceTypeAccessReview ResourceType = "access_review"
	// ResourceTypeOrgTrust is a trust between two organizations (RFC-058).
	ResourceTypeOrgTrust       ResourceType = "organization_trust"
	ResourceTypeInvitation     ResourceType = "invitation"
	ResourceTypeRepository     ResourceType = "repository"
	ResourceTypeBranch         ResourceType = "branch"
	ResourceTypeComponent      ResourceType = "component"
	ResourceTypeCredential     ResourceType = "credential"
	ResourceTypeExposure       ResourceType = "exposure"
	ResourceTypeVulnerability  ResourceType = "vulnerability"
	ResourceTypeFinding        ResourceType = "finding"
	ResourceTypeFindingComment ResourceType = "finding_comment"
	ResourceTypeSLAPolicy      ResourceType = "sla_policy"
	ResourceTypeSavedView      ResourceType = "saved_view"
	ResourceTypeScan           ResourceType = "scan"
	ResourceTypeAsset          ResourceType = "asset"
	ResourceTypeCTEMCycle      ResourceType = "ctem_cycle"
	ResourceTypeAssetGroup     ResourceType = "asset_group"
	ResourceTypeSettings       ResourceType = "settings"
	ResourceTypeToken          ResourceType = "token"
	ResourceTypeSensor         ResourceType = "sensor"
	ResourceTypeScanZone       ResourceType = "scan_zone"
	ResourceTypeProxyPool      ResourceType = "proxy_pool"
	ResourceTypeWordlist       ResourceType = "wordlist"
	ResourceTypeContentRule    ResourceType = "content_rule"
	ResourceTypeGroup          ResourceType = "group"
	ResourceTypePermissionSet  ResourceType = "permission_set"
	ResourceTypeRole           ResourceType = "role"
	ResourceTypeScanWorkflow   ResourceType = "scan_workflow"
	ResourceTypeCampaign       ResourceType = "pentest_campaign"
	// ResourceTypeRemediationCampaign is a Mobilization remediation campaign
	// (table remediation_campaigns), not a pentest campaign.
	ResourceTypeRemediationCampaign ResourceType = "remediation_campaign"
	ResourceTypeScanWorkflowStep    ResourceType = "scan_workflow_step"
	ResourceTypeScanRun             ResourceType = "scan_run"
	ResourceTypeExplorationLead     ResourceType = "exploration_lead"
	ResourceTypeScanConfig          ResourceType = "scan_config"
	ResourceTypeScanProfile         ResourceType = "scan_profile"
	ResourceTypeCommand             ResourceType = "command"
	ResourceTypeWorkflow            ResourceType = "workflow"
	ResourceTypeWorkflowRun         ResourceType = "workflow_run"
	ResourceTypeCapability          ResourceType = "capability"
	ResourceTypeTool                ResourceType = "tool"
	ResourceTypeRuleSource          ResourceType = "rule_source"
	ResourceTypeRuleOverride        ResourceType = "rule_override"
	ResourceTypeIngest              ResourceType = "ingest"
	ResourceTypeAITriage            ResourceType = "ai_triage"
	ResourceTypeMCPTool             ResourceType = "mcp_tool"
	ResourceTypeMCPPrompt           ResourceType = "mcp_prompt"
	ResourceTypeAPIKey              ResourceType = "api_key"
	ResourceTypeSAMLConfig          ResourceType = "saml_config"
	ResourceTypeIdentityProvider    ResourceType = "identity_provider"
	ResourceTypeVerifiedDomain      ResourceType = "verified_domain"
	ResourceTypeEASMLookalikeWatch  ResourceType = "easm_lookalike_watch"
	ResourceTypeEASMNetworkSeed     ResourceType = "easm_network_seed"
	ResourceTypeWebWatch            ResourceType = "web_watch"
	// ResourceTypeSSOChange is an SSO change waiting for an owner's approval.
	ResourceTypeSSOChange ResourceType = "sso_change"
	// ResourceTypeSCIMGroupMapping is the organization's SCIM group -> role
	// mapping set (resource id: the tenant id).
	ResourceTypeSCIMGroupMapping ResourceType = "scim_group_mapping"
	// ResourceTypeAuditChain is a tenant's audit hash-chain; the resource id
	// of a rebaseline event is the rebaseline (archive) id.
	ResourceTypeAuditChain     ResourceType = "audit_chain"
	ResourceTypeTemplateSource ResourceType = "template_source"
	ResourceTypeScopeTarget    ResourceType = "scope_target"
	ResourceTypeScopeExclusion ResourceType = "scope_exclusion"
	// ResourceTypeBountyProgram is a bug-bounty program (RFC-065).
	ResourceTypeBountyProgram ResourceType = "bounty_program"
	// ResourceTypeAuthorizationLetter is a letter of authorization (RFC-065 §13).
	ResourceTypeAuthorizationLetter ResourceType = "authorization_letter"
	// ResourceTypeSuppressionRule is a finding suppression rule.
	ResourceTypeSuppressionRule ResourceType = "suppression_rule"
	ResourceTypeScannerTemplate ResourceType = "scanner_template"
	ResourceTypeIntegration     ResourceType = "integration"
	ResourceTypeReportSchedule  ResourceType = "report_schedule"
	ResourceTypeEASMSeed        ResourceType = "easm_seed"
)

// String returns the string representation of the resource type.
func (r ResourceType) String() string {
	return string(r)
}

// IsValid checks if the resource type is valid.
func (r ResourceType) IsValid() bool {
	switch r {
	case ResourceTypeUser, ResourceTypeTenant, ResourceTypeMembership, ResourceTypeAccessReview,
		ResourceTypeInvitation, ResourceTypeRepository, ResourceTypeBranch,
		ResourceTypeComponent, ResourceTypeVulnerability, ResourceTypeFinding,
		ResourceTypeFindingComment, ResourceTypeSLAPolicy, ResourceTypeSavedView, ResourceTypeScan,
		ResourceTypeAsset, ResourceTypeCTEMCycle, ResourceTypeAssetGroup, ResourceTypeSettings, ResourceTypeToken, ResourceTypeSensor, ResourceTypeScanZone, ResourceTypeProxyPool, ResourceTypeWordlist, ResourceTypeContentRule,
		ResourceTypeGroup, ResourceTypePermissionSet, ResourceTypeRole,
		ResourceTypeScanWorkflow, ResourceTypeScanWorkflowStep, ResourceTypeScanRun, ResourceTypeScanConfig,
		ResourceTypeExplorationLead,
		ResourceTypeScanProfile, ResourceTypeCommand,
		ResourceTypeWorkflow, ResourceTypeWorkflowRun, ResourceTypeCapability, ResourceTypeTool,
		ResourceTypeRuleSource, ResourceTypeRuleOverride, ResourceTypeIngest, ResourceTypeAITriage, ResourceTypeAIAnalysis, ResourceTypeAIKnowledge,
		ResourceTypeCampaign, ResourceTypeMCPTool, ResourceTypeMCPPrompt, ResourceTypeAPIKey,
		ResourceTypeSAMLConfig, ResourceTypeIdentityProvider, ResourceTypeVerifiedDomain, ResourceTypeEASMNetworkSeed, ResourceTypeEASMLookalikeWatch, ResourceTypeWebWatch, ResourceTypeSSOChange,
		ResourceTypeSCIMGroupMapping, ResourceTypeOrgTrust,
		ResourceTypeCredential, ResourceTypeExposure, ResourceTypeAuditChain, ResourceTypeTemplateSource,
		ResourceTypeScopeTarget, ResourceTypeScopeExclusion, ResourceTypeBountyProgram, ResourceTypeAuthorizationLetter, ResourceTypeSuppressionRule, ResourceTypeScannerTemplate, ResourceTypeIntegration,
		ResourceTypeRemediationCampaign, ResourceTypeRemediationTask, ResourceTypeVulnerabilitySelection, ResourceTypeRemediationSuggestion, ResourceTypeRemediationAction, ResourceTypeReportSchedule, ResourceTypeEASMSeed,
		ResourceTypeFindingApproval, ResourceTypeSupportGrant,
		ResourceTypeAIWork, ResourceTypeMCPAIAgent:
		return true
	}
	return isConfigResourceType(r)
}

// Result represents the outcome of an action.
type Result string

const (
	ResultSuccess Result = "success"
	ResultFailure Result = "failure"
	ResultDenied  Result = "denied"
)

// String returns the string representation of the result.
func (r Result) String() string {
	return string(r)
}

// IsValid checks if the result is valid.
func (r Result) IsValid() bool {
	switch r {
	case ResultSuccess, ResultFailure, ResultDenied:
		return true
	}
	return false
}

// Severity represents the severity level of an audit event.
type Severity string

const (
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// String returns the string representation of the severity.
func (s Severity) String() string {
	return string(s)
}

// IsValid checks if the severity is valid.
func (s Severity) IsValid() bool {
	switch s {
	case SeverityLow, SeverityMedium, SeverityHigh, SeverityCritical:
		return true
	}
	return false
}

// SeverityForAction returns the default severity for an action.
func SeverityForAction(a Action) Severity {
	switch a {
	// Critical - security-related actions
	case ActionUserDeleted, ActionTenantDeleted, ActionTokenRevoked,
		ActionAuthFailed, ActionPermissionDenied,
		ActionSensorRevoked, ActionSensorDeleted,
		ActionSecurityValidationFailed, ActionSecurityCrossTenantAccess,
		ActionAuditChainRebaselined, ActionMemberDataErased, ActionSuppressionRuleSelfApproved,
		ActionMemberOwnershipTransferred, ActionOwnerRoleDriftRemoved,
		ActionMemberOwnerInvitationAccepted,
		ActionExposureDispositionSelfApproved:
		return SeverityCritical

	// High - privilege changes and scan workflow failures
	case ActionSSOSAMLConfigUpdated, ActionSSOSAMLConfigDeleted,
		ActionSSOIdentityProviderCreated, ActionSSOIdentityProviderUpdated, ActionSSOIdentityProviderDeleted,
		ActionSSOVerifiedDomainAdded, ActionSSOVerifiedDomainVerified, ActionSSOVerifiedDomainDeleted,
		ActionSSOVerifiedDomainJITChanged,
		ActionSSOChangeRequested, ActionSSOChangeApproved, ActionSSOChangeRejected, ActionSSOOwnerSetupChanged,
		ActionSSOConnectionTurnedOff, ActionSSOLocked, ActionSSOUnlocked,
		ActionSCIMGroupMappingsUpdated,
		ActionUserSuspended, ActionUserDeactivated,
		ActionAuthMFADisabled, ActionAuthMFAReset, ActionAuthMFAFailed, ActionAuthMFARecoveryCodeUsed,
		ActionAuthIdentityLinked, ActionAuthIdentityUnlinked,
		ActionAuthStepUpFailed,
		ActionMemberRemoved, ActionMemberRoleChanged, ActionMemberSuspended, ActionMemberOffboarded,
		ActionMemberOwnershipTransferRequested, ActionMemberOwnerInvitationSent,
		ActionCampaignMemberRemoved, ActionCampaignMemberRoleChanged, ActionCampaignDeleted,
		ActionCampaignGroupRemoved, ActionCampaignGroupRoleChanged,
		ActionSensorDeactivated, ActionSensorKeyRegenerated, ActionSensorKeyRenewalRefused,
		ActionAPIKeyRevoked, ActionAPIKeyDeleted,
		ActionRoleDeleted, ActionRoleAssigned, ActionRoleUnassigned, ActionUserRolesUpdated,
		ActionCredentialDeleted, ActionCredentialRevealed,
		ActionTemplateSourceCredentialAttached,
		ActionScanWorkflowDeleted, ActionScanRunFailed, ActionScanRunCanceled,
		// Widening what sensors scan, and the code they run.
		ActionScopeTargetCreated, ActionScopeTargetActivated, ActionScopeTargetReplaced, ActionScopeProviderKept, ActionEASMSeedCreated,
		ActionScopeTargetApproved, ActionScopeSettingsUpdated, ActionScopeTargetSelfApproved, ActionScopeTargetT2Downgraded,
		ActionBountyProgramImported, ActionBountyProgramTermsAccepted, ActionBountyProgramScopeReplaced,
		ActionBountyProgramResumed, ActionScopeLetterUploaded, ActionScopeLetterRevoked,
		ActionScopeExclusionDeleted, ActionScopeExclusionDeactivated,
		ActionScannerTemplateCreated, ActionScannerTemplateUpdated, ActionScannerTemplateApproved,
		// Deleting an asset also deletes its findings.
		ActionAssetDeleted,
		// A refused own approval: someone tried to skip the second approver.
		ActionSuppressionRuleSelfApprovalRefused, ActionExposureDispositionSelfApprovalRefused,
		// A high or critical exposure hidden or accepted by one person alone.
		ActionExposureDispositionDecidedAlone,
		// Findings closed because their assets went out of scope (an insider
		// could use it to hide findings: it is reviewed like a deletion).
		ActionScopeEffectsApplied,
		// A cycle closed past a coverage check that could not run.
		ActionCTEMCycleCloseOverridden,
		// Whether leaked secret values are kept.
		ActionTenantCredentialSettingsUpdated:
		return SeverityHigh

	// Medium - important changes
	case ActionUserCreated, ActionUserActivated,
		ActionAuthMFAEnabled, ActionAuthMFARecoveryCodesRegenerated, ActionAuthMFAReplaced, ActionAuthSetupCodeRequested, ActionPlatformUserSetupCodeIssued, ActionAuthSessionRevoked, ActionAuthPasswordChanged,
		ActionAuthStepUp,
		ActionTenantCreated, ActionTenantUpdated, ActionTenantModulesUpdated,
		ActionTenantRiskScoringUpdated, ActionTenantRiskScoresRecalculated, ActionTenantAssetSourceUpdated,
		ActionTenantAssetLifecycleUpdated, ActionTenantRetestUpdated, ActionTenantClosureUpdated, ActionTenantEvidenceUpdated, ActionTenantVulnMatchingUpdated, ActionTenantCyclePolicyUpdated,
		ActionAssetLifecycleRun, ActionAssetLivenessApplied, ActionAssetMarkedStale, ActionAssetReactivated,
		ActionAssetProviderAddressesMoved, ActionAssetProviderAddressesRestored,
		ActionAssetLifecycleSnoozed, ActionAssetLifecycleUnsnoozed, ActionAssetAttributionDecided,
		ActionAssetAttributionAutoConfirmed, ActionAssetAttributionChildrenLinked,
		ActionAssetCreateMerged, ActionAssetGovernedTagsChanged, ActionFindingsRefingerprinted, ActionFindingsReclassified, ActionFindingsOpenWorkRecounted, ActionAssetsMerged, ActionFindingSLACorrected, ActionWebEndpointsBackfilled,
		ActionAssetBulkStatusChanged, ActionAssetBulkTagsChanged, ActionAssetKeptHidden, ActionAssetCrownJewelChanged, ActionAssetImported, ActionAssetRenamed,
		ActionMemberAdded, ActionInvitationAccepted,
		ActionCampaignCreated, ActionCampaignUpdated, ActionCampaignStatusChanged,
		ActionCampaignMemberAdded, ActionCampaignGroupAdded,
		ActionRepositoryDeleted, ActionDataExported,
		ActionSensorCreated, ActionSensorActivated, ActionSensorKeyRenewed,
		ActionAPIKeyCreated,
		ActionRoleCreated, ActionRoleUpdated,
		ActionScanWorkflowCreated, ActionScanWorkflowUpdated, ActionScanRunTriggered, ActionScanRunCompleted, ActionScanRunPartial,
		ActionScanConfigCreated, ActionScanConfigTriggered,
		ActionScanProfileDeleted, ActionScanProfileDefaultSet, ActionScanProfileQualityGateUpdated,
		ActionCredentialCreated, ActionCredentialUpdated, ActionCredentialAccessed,
		ActionCapabilityCreated, ActionCapabilityUpdated, ActionCapabilityDeleted,
		ActionToolCreated, ActionToolUpdated, ActionToolDeleted, ActionToolCapabilitiesSet,
		ActionToolActivated, ActionToolDeactivated, ActionToolConfigUpdated, ActionToolConfigDeleted,
		ActionScopeTargetUpdated, ActionScopeTargetDeleted, ActionScopeTargetDeactivated,
		ActionScopeExclusionCreated, ActionScopeExclusionUpdated, ActionScopeExclusionActivated,
		ActionScopeExclusionApproved, ActionScopeExclusionRejected,
		ActionSuppressionRuleCreated, ActionSuppressionRuleUpdated, ActionSuppressionRuleRejected, ActionSuppressionRuleExpired,
		ActionSuppressionRuleApproved,
		ActionExposureDispositionApproved, ActionExposureDispositionRejected, ActionExposureSeverityChanged,
		ActionSuppressionRuleReviewed, ActionSuppressionRuleSigned, ActionSuppressionRuleApprovalRefused, ActionSuppressionRuleDeleted,
		ActionReportScheduleCreated, ActionReportScheduleActivated, ActionReportScheduleDeleted, ActionReportScheduleDeactivated,
		ActionEASMSeedUpdated, ActionEASMSeedDeleted,
		ActionScannerTemplateDeprecated, ActionScannerTemplateDeleted,
		ActionRuleSourceCreated, ActionRuleSourceUpdated, ActionRuleSourceDeleted,
		ActionRuleOverrideCreated, ActionRuleOverrideUpdated, ActionRuleOverrideDeleted,
		ActionSSODraftSaved, ActionSSODraftDiscarded,
		ActionIngestFailed, ActionIngestPartialSuccess, ActionOrganizationEntryRefused:
		return SeverityMedium

	// Low - regular operations (including sensor.updated, sensor.connected, sensor.disconnected)
	default:
		if sev, ok := registeredSeverity(a); ok {
			return sev
		}
		return SeverityLow
	}
}

// Changes represents before/after values for an update operation.
type Changes struct {
	Before map[string]any `json:"before,omitempty"`
	After  map[string]any `json:"after,omitempty"`
}

// NewChanges creates a new Changes instance.
func NewChanges() *Changes {
	return &Changes{
		Before: make(map[string]any),
		After:  make(map[string]any),
	}
}

// SetBefore sets a before value.
func (c *Changes) SetBefore(key string, value any) *Changes {
	c.Before[key] = value
	return c
}

// SetAfter sets an after value.
func (c *Changes) SetAfter(key string, value any) *Changes {
	c.After[key] = value
	return c
}

// Set sets both before and after values.
func (c *Changes) Set(key string, before, after any) *Changes {
	c.Before[key] = before
	c.After[key] = after
	return c
}

// IsEmpty checks if changes are empty.
func (c *Changes) IsEmpty() bool {
	return len(c.Before) == 0 && len(c.After) == 0
}

// String returns a string representation of changes.
func (c *Changes) String() string {
	if c.IsEmpty() {
		return "no changes"
	}
	return fmt.Sprintf("before: %v, after: %v", c.Before, c.After)
}
