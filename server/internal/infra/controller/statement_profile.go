package controller

// How each controller's SQL stays inside the app role's statement_timeout
// (deploy/postgres/least-privilege-roles.sql, default 60s). A background job
// whose statement can outlast that limit at scale must raise the limit for its
// own transaction (SET LOCAL statement_timeout, see
// internal/infra/postgres/statement_timeout.go) or work in batches that stay
// under it. TestEveryControllerDeclaresItsStatementProfile fails when a
// controller is added without an entry here. The inventory of the long
// statements is in docs/deployment/database-roles.md.

// SQLProfile says how a controller's statements are bounded.
type SQLProfile string

const (
	// SQLLight: point statements and index-bound reads or updates; none grows
	// with the data set.
	SQLLight SQLProfile = "light"
	// SQLBatched: set-based work in keyset or LIMIT batches; each statement
	// touches a bounded number of rows and finishes under the role limit.
	SQLBatched SQLProfile = "batched"
	// SQLLong: runs statements that can legitimately exceed the role limit
	// (bulk feed upserts, full-table sweeps, merges, dashboard run steps); each
	// sets an explicit bounded SET LOCAL statement_timeout.
	SQLLong SQLProfile = "long"
)

// sqlProfiles is keyed by the controller's Go type name.
var sqlProfiles = map[string]SQLProfile{
	// long: explicit, bounded SET LOCAL in the repository methods they call.
	"ThreatIntelRefreshController":       SQLLong, // EPSS/KEV upserts, catalog propagation, finding EPSS refresh, intel enqueue
	"FindingPriorityController":          SQLLong, // priority queue enqueue and batch writes
	"FindingPriorityReconcileController": SQLLong, // per-tenant reconcile enqueue over all open findings
	"DashboardFactsController":           SQLLong, // dirty-queue processing
	"AssetDomainMembershipController":    SQLLong, // queue batch: SET LOCAL statement_timeout 60s in ProcessQueue
	"AssetPortsController":               SQLLong, // queue batch: SET LOCAL statement_timeout 30s in ProcessQueue
	"AssetHealthController":              SQLLong, // batch: SET LOCAL statement_timeout 30s in RefreshBatch
	"OwnerConfirmationController":        SQLLong, // one tenant pass: SET LOCAL statement_timeout 60s in Run
	"DashboardFactReconcileController":   SQLLong, // full run steps, partition upkeep
	"DashboardDaySnapshotController":     SQLLong, // one organization at a time: SET LOCAL statement_timeout 2 min in WriteDaySnapshot
	"ControlLoweringController":          SQLLong, // one organization at a time: SET LOCAL statement_timeout 15 min when its open findings are queued
	"SurfaceChangeDaysController":        SQLLong, // one organization at a time: SET LOCAL statement_timeout 2 min in WriteChangeDays

	"VulnFeedImportController":            SQLLong,  // CVE corpus chunks and bundle finish
	"FeedRelayController":                 SQLLong,  // the relay's import runs the CVE corpus import
	"offlineGate":                         SQLLight, // a wrapper: the wrapped controller's profile applies
	"VulnMatchController":                 SQLLong,  // software match invalidation and version matching
	"AuditRetentionController":            SQLLong,  // chain prefix prune
	"EvidenceRetentionController":         SQLLong,  // evidence secret and evidence deletes
	"CIRetentionController":               SQLLong,  // run token clearing
	"AttachmentRetentionController":       SQLLong,  // orphan marking over all attachments
	"WebEvidenceRetentionController":      SQLLong,  // capture deletes
	"IngestWorkerController":              SQLLong,  // asset and finding batch upserts, payload clearing
	"EventRetentionController":            SQLLong,  // vuln event and sensor result prunes
	"FindingTextChecksController":         SQLLong,  // digest of every handwritten text: SET LOCAL statement_timeout 5 min
	"AssetTechnologyBackfillController":   SQLBatched,
	"AssetSoftwareLinkBackfillController": SQLBatched, // per-tenant keyset batches of technology links
	"SourceRetirementController":          SQLBatched, // retired import sources: archive and restore batches of 1,000 findings
	"DashboardSnapshotsController":        SQLBatched, // per-tenant widget reads over the fact tables, 5 s context timeout each
	"EASMPostureController":               SQLLong,    // per-organization posture rebuild: SET LOCAL statement_timeout 2 min in Rebuild
	"AssetIdentityBackfillController":     SQLBatched,
	"PriorityAuditRetentionController":    SQLBatched,
	"AIAgentWorkSweepController":          SQLBatched, // open work only; rows somebody holds are left out
	"ScanExclusionStopController":         SQLBatched, // running probing jobs under a newer exclusion, keyset pages of 500
	"TicketHoldReleaseController":         SQLBatched,
	"ScannerOutputRetentionController":    SQLBatched,
	"CommandLogRetentionController":       SQLBatched,
	"IngestReceiptRetentionController":    SQLBatched, // action rows, run receipts, daily facts in LIMIT batches
	"IngestQueueRetentionController":      SQLBatched, // finished jobs, reports and stored upload parts in LIMIT batches
	"HeartbeatHistoryRetentionController": SQLBatched,
	"WebSurfaceRetentionController":       SQLBatched,
	"WebVerifyController":                 SQLBatched,
	"AccessRequestRetentionController":    SQLBatched,
	"AssistantRetentionController":        SQLBatched,
	"SignupEventRetentionController":      SQLBatched,
	"RefusedSignInRetentionController":    SQLBatched,
	"DataExpirationController":            SQLBatched,
	"PurgeController":                     SQLBatched,
	"AssetPurgeController":                SQLBatched,
	"OneOffScanArchiveController":         SQLBatched,
	"IdleToolClosureController":           SQLBatched, // 200 findings per statement
	"CoverageScheduler":                   SQLBatched, // keyset batches per tenant and capability
	"ExplorationController":               SQLBatched, // per tenant: rule candidates, frontier reads and run findings under LIMIT; rollup over one exploration's leads
	"AssetCoverageController":             SQLBatched,
	"AssetRiskScoreController":            SQLBatched,
	"AssetRiskReconcileController":        SQLBatched,
	"QueuePriorityController":             SQLBatched,
	"RiskSnapshotController":              SQLBatched,
	"AssetLifecycleController":            SQLBatched,
	"AssetEnrichmentController":           SQLBatched,
	"AssetChangeTimelineController":       SQLBatched,
	"GraphEnrichmentController":           SQLBatched,
	"OwnerResolutionController":           SQLBatched,
	"ProgramAssignmentController":         SQLBatched,
	"ProgramFeedController":               SQLBatched,
	"ProgramSyncController":               SQLBatched,
	"ScopeReconciliationController":       SQLBatched,
	"ScopeJoinController":                 SQLBatched,
	"AssetGroupRulesController":           SQLBatched, // id pages of 1000 per statement; one transaction per group result
	"ScopePendingController":              SQLBatched,
	"ScanApprovalHoldController":          SQLBatched, // one organization per statement
	"ScopeAttestationController":          SQLBatched,
	"ReportFileMigrationController":       SQLBatched,
	"RemediationProgressController":       SQLBatched,
	"RemediationSuggestionController":     SQLBatched,
	"RemediationTaskController":           SQLBatched,
	"ScopeEffectsController":              SQLBatched,
	"AssetLivenessController":             SQLBatched,
	"RemediationTaskQueryController":      SQLBatched,
	"ThreatAlertResponseController":       SQLBatched,
	"ThreatAlertPlannerController":        SQLBatched,
	"ThreatModelRefreshController":        SQLBatched,
	"SLAEscalationController":             SQLBatched,
	"CertificateExpiryController":         SQLBatched, // per organization keyset batches of open expiring exposures
	"StoredFindingScreenController":       SQLBatched, // per organization keyset batches of open findings
	"AuditChainVerifyController":          SQLBatched, // keyset over the chain
	"CISweepController":                   SQLBatched,
	"EASMLookalikeController":             SQLBatched,
	"PageMonitorController":               SQLBatched,
	"EASMNetworkSeedController":           SQLBatched,
	"EASMAddressAutoAddController":        SQLBatched,
	"TenableSCSyncController":             SQLBatched,
	"EdgeSyncController":                  SQLBatched,
	"DefectDojoSyncController":            SQLBatched,
	"SCMSyncController":                   SQLBatched,

	// light.
	"ApprovalDigestController":           SQLLight,
	"WorkEmailController":                SQLLight,
	"ApprovalExpirationController":       SQLLight,
	"ApprovalMaterialChangeController":   SQLLight,
	"AttachmentScanController":           SQLLight,
	"AutomationRunReaper":                SQLLight,
	"AutomationRunRetention":             SQLBatched,
	"CertMonitorController":              SQLLight,
	"CIAlertsController":                 SQLLight,
	"ContentSourceSyncController":        SQLLight,
	"CIDecorationController":             SQLLight,
	"ControlTestSchedulerController":     SQLLight,
	"DomainExpiryController":             SQLLight,
	"DomainReverifyController":           SQLLight,
	"SAMLCertExpiryController":           SQLLight,
	"SSOSecretExpiryController":          SQLLight,
	"DurableJobsController":              SQLLight,
	"EASMDNSController":                  SQLLight,
	"EASMWeeklyDigestController":         SQLLight,
	"IdleWorkspaceController":            SQLLight,
	"AIAgentSweepController":             SQLLight,
	"AIWorkerRunSweepController":         SQLBatched,
	"AIUseCaseDowngradeController":       SQLLight,
	"JobRecoveryController":              SQLLight,
	"MemberAccessExpiryController":       SQLLight,
	"APIKeyExpiryNoticeController":       SQLLight,
	"ProxyPoolReachNoticeController":     SQLLight,
	"SensorPauseExpiryController":        SQLLight,
	"ScopeLetterExpiryNoticeController":  SQLLight,
	"ReportScheduler":                    SQLLight,
	"RetestScheduler":                    SQLLight,
	"RoleSyncController":                 SQLLight,
	"ScanRetryController":                SQLLight,
	"ScanTimeoutController":              SQLLight,
	"ScanWindowClosingController":        SQLLight,
	"SensorHealthController":             SQLLight,
	"SensorLegacyKeysController":         SQLLight,
	"StalledRunRepairController":         SQLLight,
	"TaskTicketController":               SQLLight,
	"TicketIssueCheckController":         SQLLight,
	"TicketingConnectionRetryController": SQLLight,
	"JiraChangeReadController":           SQLLight,
	"TeamMembershipExpiryController":     SQLLight,
	"ServiceKeyCreatorController":        SQLLight,
	"VersionCheckController":             SQLLight,
	"VEXRequestCleanupController":        SQLLight,
	"VEXRequestNoticeController":         SQLLight,
	"VEXStatementExpiryController":       SQLLight,
}
