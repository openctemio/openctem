package server

import (
	"github.com/openctemio/openctem/server/internal/infra/postgres"
)

// Repositories holds all repository instances.
type Repositories struct {
	// Core
	User   *postgres.UserRepository
	Tenant *postgres.TenantRepository
	Audit  *postgres.AuditRepository

	// Assets & Components
	Asset                   *postgres.AssetRepository
	RepoExt                 *postgres.RepositoryExtensionRepository
	RepoIdentity            *postgres.RepositoryIdentityRepository
	Component               *postgres.ComponentRepository
	VEXStatement            *postgres.VEXStatementRepository
	LicensePolicy           *postgres.LicensePolicyRepository
	AssetGroup              *postgres.AssetGroupRepository
	AssetType               *postgres.AssetTypeRepository
	AssetTypeCat            *postgres.AssetTypeCategoryRepository
	ScopeTarget             *postgres.ScopeTargetRepository
	ScopeExcl               *postgres.ScopeExclusionRepository
	AssetService            *postgres.AssetServiceRepository            // CTEM: Network services on assets
	WebEndpoint             *postgres.WebEndpointRepository             // Web surface: endpoints under origin assets (RFC-056)
	Software                *postgres.SoftwareRepository                // Software catalog and asset links (RFC-066)
	CVECorpus               *postgres.CVECorpusRepository               // CVE corpus for inventory matching (RFC-066)
	AdvisoryCards           *postgres.AdvisoryCardRepository            // advisory cards from the signed bundle (RFC-117)
	VulnEvent               *postgres.VulnEventRepository               // material vulnerability changes (RFC-117)
	ThreatAlert             *postgres.ThreatAlertRepository             // emerging-threat alerts (RFC-117)
	ThreatAlertResponse     *postgres.ThreatAlertResponseRepository     // responses to emerging-threat alerts
	SoftwareMatch           *postgres.SoftwareMatchRepository           // Inventory vulnerability matcher (RFC-066)
	AssetAttributeSources   *postgres.AssetAttributeSourceRepository    // Per-source asset attribute values (RFC-069)
	AssetFreshness          *postgres.AssetFreshnessRepository          // Last observation per attribute class (RFC-075)
	AssetTechnology         *postgres.AssetTechnologyRepository         // Detected technologies (RFC-112)
	AssetTechnologyBackfill *postgres.AssetTechnologyBackfillRepository // Technology backfill (RFC-112)
	AssetCoverage           *postgres.AssetCoverageRepository           // Coverage ledger (RFC-093)
	AssetResolution         *postgres.AssetResolutionRepository         // Whether host names resolve (not_resolving names are skipped by active stages)
	NameResolution          *postgres.NameResolutionRepository          // What each sensor resolves a name to (split-horizon routing)
	AssetWildcardDNS        *postgres.AssetWildcardDNSRepository        // Names that resolve only through a wildcard (RFC-088 A4)
	AssetEnrichmentRequests *postgres.AssetEnrichmentRequestRepository  // Automatic enrichment requests (RFC-075)
	AssetChangeEvents       *postgres.AssetChangeEventRepository        // Asset change timeline (RFC-069)
	DashboardFacts          *postgres.DashboardFactsRepository          // Dashboard fact layer upkeep
	DashboardWidget         *postgres.DashboardWidgetRepository         // Typed widget reads over the facts
	DashboardSnapshot       *postgres.DashboardSnapshotRepository       // Stored dashboard results and the refresh budget
	EASMPosture             *postgres.EASMPostureRepository             // Attack surface posture facts and state
	APISpec                 *postgres.APISpecRepository                 // API descriptions of web origins (RFC-056)
	AssetStateHistory       *postgres.AssetStateHistoryRepository       // CTEM: State change audit log
	AssetRelationship       *postgres.AssetRelationshipRepository       // CTEM: Asset topology graph
	RelationshipSuggestion  *postgres.RelationshipSuggestionRepository  // CTEM: Relationship suggestions
	ThreatModel             *postgres.ThreatModelRepository             // CTEM: Continuous threat models
	AttackerProfileReader   *postgres.AttackerProfileReader             // CTEM: Attacker profiles (generation input)

	// Vulnerabilities & Findings
	Vulnerability    *postgres.VulnerabilityRepository
	Finding          *postgres.FindingRepository
	FindingComment   *postgres.FindingCommentRepository
	CommentReaction  *postgres.CommentReactionRepository
	FindingApproval  *postgres.FindingApprovalRepository
	SeverityRequest  *postgres.SeverityRequestRepository
	AssetRiskRequest *postgres.AssetRiskRequestRepository
	FindingActivity  *postgres.FindingActivityRepository
	ViaLabel         *postgres.ViaLabelRepository
	AITriage         *postgres.AITriageRepository              // AI-powered vulnerability triage
	AITriageBudget   *postgres.AITriageBudgetRepository        // Per-tenant LLM token budget (RFC-008)
	TenantAISettings *postgres.TenantAISettingsRepository      // Organizations' AI settings (consent, source, own provider)
	AIAssistant      *postgres.AIAssistantRepository           // Each person's assistant conversations
	AIAnalysis       *postgres.AIAnalysisRepository            // AI agents, their owners and runs
	AIMaskMaps       *postgres.AIMaskMapRepository             // Per AI run masking maps (encrypted, expiring)
	AIKnowledge      *postgres.AIKnowledgeRepository           // Knowledge sources for AI agents and what runs retrieved
	DataFlow         *postgres.DataFlowRepository              // Data flow traces for taint tracking
	FindingSource    *postgres.FindingSourceRepository         // Finding source configuration
	FindingSourceCat *postgres.FindingSourceCategoryRepository // Finding source categories

	// Exposures & Threat Intel
	Exposure             *postgres.ExposureRepository
	ExposureStateHistory *postgres.ExposureStateHistoryRepository
	ThreatIntel          *postgres.ThreatIntelRepository

	// Dashboard & Branch
	Dashboard *postgres.DashboardRepository
	Branch    *postgres.BranchRepository

	// Pentest
	PentestCampaign       *postgres.PentestCampaignRepository
	PentestCampaignMember *postgres.PentestCampaignMemberRepository
	PentestCampaignGroups *postgres.PentestCampaignGroupGrantRepository
	PentestSignoff        *postgres.PentestCampaignSignoffRepository
	PentestSecret         *postgres.PentestCampaignSecretRepository
	PentestRetest         *postgres.PentestRetestRepository
	PentestTemplate       *postgres.PentestTemplateRepository
	PentestReport         *postgres.PentestReportRepository
	PentestReportTemplate *postgres.PentestReportTemplateRepository
	PentestChecklistTpl   *postgres.PentestChecklistTemplateRepository
	PentestChecklist      *postgres.PentestCampaignChecklistRepository

	// Attachments (file upload metadata)
	Attachment *postgres.AttachmentRepository

	// Compliance
	ComplianceFramework  *postgres.ComplianceFrameworkRepository
	ComplianceControl    *postgres.ComplianceControlRepository
	ComplianceAssessment *postgres.ComplianceAssessmentRepository
	ComplianceMapping    *postgres.ComplianceMappingRepository

	// Attack Simulation & Control Testing
	Simulation    *postgres.SimulationRepository
	SimulationRun *postgres.SimulationRunRepository
	ControlTest   *postgres.ControlTestRepository

	// Threat Actor Intelligence
	ThreatActor *postgres.ThreatActorRepository

	// Remediation Campaigns
	RemediationCampaign       *postgres.RemediationCampaignRepository
	RemediationCampaignTicket *postgres.RemediationCampaignTicketRepository
	TicketLink                *postgres.TicketLinkRepository
	AssetRouteGroups          *postgres.AssetRouteGroupReader
	RemediationTask           *postgres.RemediationTaskRepository
	WorkItemSubscription      *postgres.WorkItemSubscriptionRepository
	RemediationOwnerAccess    *postgres.RemediationOwnerAccessRepository
	RemediationSuggestion     *postgres.RemediationSuggestionRepository
	TicketMapping             *postgres.TicketMappingRepository
	ImportMapping             *postgres.ImportMappingRepository
	TicketCreatePolicy        *postgres.TicketCreatePolicyRepository
	TicketingSyncSettings     *postgres.TicketingSyncSettingsRepository
	ConnectionStatus          *postgres.ConnectionStatusRepository
	JiraChanges               *postgres.JiraChangeRepository
	TicketRoute               *postgres.TicketRouteRepository
	FindingRemediationKey     *postgres.FindingRemediationKeyRepository

	// Business Units
	BusinessUnit *postgres.BusinessUnitRepository

	// SLA & Integration
	SLA                        *postgres.SLAPolicyRepository
	Integration                *postgres.IntegrationRepository
	IntegrationSCMExt          *postgres.IntegrationSCMExtensionRepository
	IntegrationNotificationExt *postgres.IntegrationNotificationExtensionRepository
	Outbox                     *postgres.OutboxRepository
	OutboxEvent                *postgres.OutboxEventRepository
	Notification               *postgres.NotificationRepository
	// WorkMail queues e-mail about people's own work.
	WorkMail *postgres.WorkMailRepository

	// Sensors & Commands
	Sensor       *postgres.SensorRepository
	SensorAPIKey *postgres.SensorAPIKeyRepository
	// SensorSigningKey: public keys of key-bound sensors (RFC-052).
	SensorSigningKey *postgres.SensorSigningKeyRepository
	// SensorPairing: pairing requests (RFC-052).
	SensorPairing *postgres.SensorPairingRepository
	// SensorGrant: per-sensor grants (RFC-052 §5).
	SensorGrant *postgres.SensorGrantRepository
	// CollectorAsset: which assets each trusted collector source reported (RFC-040 §12).
	CollectorAsset *postgres.CollectorAssetRepository
	// SensorReach: what a sensor's lookups may answer about (fingerprints,
	// baseline diff, suppressions).
	SensorReach *postgres.SensorReachRepository
	// SensorEvent is the sensor activity timeline (sensor_events).
	SensorEvent *postgres.SensorEventRepository
	// CommandEvent is the command lifecycle (command_events): run timelines.
	CommandEvent *postgres.CommandEventRepository
	// SensorHeartbeatHistory is the per-sensor heartbeat history behind the
	// Control channel sparkline (sensor_heartbeat_history, RFC-035).
	SensorHeartbeatHistory *postgres.SensorHeartbeatHistoryRepository
	// CommandLog keeps the per-task logs sensors send (command_logs).
	CommandLog *postgres.CommandLogRepository
	RunLog     *postgres.RunLogRepository
	Command    *postgres.CommandRepository
	// ToolDurationStats are the learned per-target durations (research/122).
	ToolDurationStats *postgres.ToolDurationStatsRepository
	// SensorContentPolicy is the tenant scanner content policy (RFC-031).
	SensorContentPolicy *postgres.SensorContentPolicyRepository
	// SensorResult is the policy and quarantine for sensor results without a
	// command (RFC-040 §5.3).
	SensorResult *postgres.SensorResultRepository
	IngestJob    *postgres.IngestJobRepository
	// IngestPayload holds the sealed raw reports of queued uploads.
	IngestPayload *postgres.IngestPayloadRepository
	// KEV answers whether CVE ids are in the KEV catalog (ingest lanes).
	KEV *postgres.KEVLookup
	// IngestPolicyVersions versions the policies ingest snapshots.
	IngestPolicyVersions *postgres.IngestPolicyVersions
	// SourceRetirement holds retired import sources and their journal.
	SourceRetirement *postgres.SourceRetirementRepository
	// IngestReport tracks sensor protocol v2 results reports (RFC-026).
	IngestReport *postgres.IngestReportRepository

	// Scan coverage rotation (RFC-007)
	ScanCoverage *postgres.ScanCoverageRepository
	VAEvidence   *postgres.VAEvidenceRepository
	// ConnectorScope: what a connector's source is set to scan.
	ConnectorScope *postgres.ConnectorScopeRepository

	// Scan zones (RFC-023)
	ScanZone *postgres.ScanZoneRepository
	// ProxyPool holds proxy pools, endpoints and sensor assignments.
	ProxyPool *postgres.ProxyPoolRepository
	// ToolSourceKey holds the organization keys of third-party tool sources.
	ToolSourceKey *postgres.ToolSourceKeyRepository
	// EdgeLink holds edge sensor links and their spooled objects (RFC-159).
	EdgeLink *postgres.EdgeLinkRepository
	// CommandSecretGrant records the secret refs of each claimed job.
	CommandSecretGrant *postgres.CommandSecretGrantRepository
	// Scan window policies, overrides and the assets behind targets (RFC-067)
	ScanWindowPolicy *postgres.ScanWindowPolicyRepository
	// Finding lifecycles (RFC-110): the sub-status catalog and the schemes.
	LifecycleSubStatus *postgres.LifecycleSubStatusRepository
	LifecycleScheme    *postgres.LifecycleSchemeRepository
	ScanWindowOverride *postgres.ScanWindowOverrideRepository
	ScanWindowAsset    *postgres.ScanWindowAssetRepository
	// Content packs (RFC-061)
	ContentPack *postgres.ContentPackRepository
	// Platform content packs and channels (RFC-061)
	PlatformContentPack *postgres.PlatformContentPackRepository
	// Content catalog (RFC-099)
	ContentCatalog *postgres.ContentCatalogRepository

	// Scanning
	ScanProfile      *postgres.ScanProfileRepository
	Tool             *postgres.ToolRepository
	ToolCategory     *postgres.ToolCategoryRepository
	Capability       *postgres.CapabilityRepository
	ToolCapability   *postgres.ToolCapabilityRepository
	TenantToolConfig *postgres.TenantToolConfigRepository
	Scan             *postgres.ScanRepository
	ScanSelector     *postgres.ScanSelectorRepository
	ScannerTemplate  *postgres.ScannerTemplateRepository
	ContentSource    *postgres.ContentSourceRepository
	SecretStore      *postgres.SecretStoreRepository

	// ScanRuns
	ScanWorkflow     *postgres.ScanWorkflowRepository
	ScanRun          *postgres.ScanRunRepository
	ScanWorkflowStep *postgres.ScanWorkflowStepRepository
	StepRun          *postgres.StepRunRepository

	// Workflows
	Workflow         *postgres.AutomationRepository
	WorkflowNode     *postgres.AutomationNodeRepository
	WorkflowEdge     *postgres.AutomationEdgeRepository
	WorkflowRun      *postgres.AutomationRunRepository
	WorkflowNodeRun  *postgres.AutomationRunStepRepository
	WorkflowVersion  *postgres.AutomationVersionRepository
	WorkflowDelivery *postgres.AutomationDeliveryRepository

	// Suppressions
	Suppression *postgres.SuppressionRepository
	// FindingCorrelation stores cross-rule finding correlations.
	FindingCorrelation *postgres.FindingCorrelationRepository
	// ComplianceChecks holds benchmark check states, history and posture.
	ComplianceChecks *postgres.ComplianceCheckRepository
	// FindingIssueLinks stores same-issue links between findings.
	FindingIssueLinks *postgres.FindingIssueLinkRepository

	// Access Control
	Group *postgres.GroupRepository
	// GroupRoleBinding: team role bindings (decisions G1-G12).
	GroupRoleBinding *postgres.GroupRoleBindingRepository
	// ServiceAccount: organization-owned identities for integrations.
	ServiceAccount  *postgres.ServiceAccountRepository
	AccessControl   *postgres.AccessControlRepository
	DataScope       *postgres.DataScopeRepository
	MemberLifecycle *postgres.MemberLifecycleRepository
	// OwnershipTransfer: owner-to-member ownership transfer requests.
	OwnershipTransfer *postgres.OwnershipTransferRepository
	Role              *postgres.RoleRepository
	RolePermission    *postgres.PermissionRepository

	// Session (raw *sql.DB required)
	Session *postgres.SessionRepository
	// EntryMarks keeps organization.entered to one entry for each session.
	EntryMarks   *postgres.SessionOrganizationMarks
	RefreshToken *postgres.RefreshTokenRepository
	// UserMFA holds user two-factor state (TOTP secret, recovery codes,
	// login challenges).
	UserMFA *postgres.UserMFARepository
	// MFAAccess finds and ends access that does not meet a two-factor rule.
	MFAAccess *postgres.MFAAccessRepository

	// Admin (Platform Admin)
	Admin        *postgres.AdminRepository
	SignupPolicy *postgres.SignupPolicyRepository
	JoinRequest  *postgres.JoinRequestRepository
	// AccountDeletion: self-service account deletions (RFC-104).
	AccountDeletion *postgres.AccountDeletionRepository
	// PlatformSetting stores the other console settings (RFC-079).
	PlatformSetting *postgres.PlatformSettingRepository
	ScanPolicy      *postgres.ScanPolicyRepository
	ScanApproval    *postgres.ScanApprovalRepository
	AccessRequest   *postgres.AccessRequestRepository
	Limits          *postgres.LimitsRepository
	IdleLifecycle   *postgres.IdleLifecycleRepository
	// OrganizationStatus: suspended organizations
	// (docs/architecture/organization-suspension.md).
	OrganizationStatus *postgres.OrganizationStatusRepository
	AdminAuditLog      *postgres.AuditLogRepository
	// SignupEvent stores the console's sign-up feed and its burst thresholds.
	SignupEvent *postgres.SignupEventRepository
	// SupportAccess stores support grants and sessions; SupportRead is the
	// read model a support session sees (RFC-063).
	SupportAccess *postgres.SupportAccessRepository
	SupportRead   *postgres.SupportReadRepository
	// SecurityOverview counts the rows behind the security overview.
	SecurityOverview *postgres.SecurityOverviewRepository
	AdminOrg         *postgres.AdminOrganizationRepository
	AdminConsole     *postgres.AdminConsoleRepository
	// AdminFactor stores console security keys and recovery codes (RFC-078),
	// on the console pool (UseAdminDB).
	AdminFactor *postgres.AdminFactorRepository
	PlatformIdP *postgres.PlatformIdPRepository
	// AdminDB is the pool of the console's identity tables (UseAdminDB).
	AdminDB *postgres.DB
	// SSOEnforcement backs the Require SSO guard (preconditions, revoke at enable).
	SSOEnforcement *postgres.SSOEnforcementRepository

	// Target Mappings (scanner target type -> asset type)
	TargetMapping *postgres.TargetMappingRepository

	// API Keys & Webhooks
	APIKey *postgres.APIKeyRepository
	// MCPOAuth is the OAuth state of the MCP endpoint (RFC-062).
	MCPOAuth *postgres.MCPOAuthRepository

	// Licensing (modules from database)
	Module       *postgres.ModuleRepository
	TenantModule *postgres.TenantModuleRepository

	// SSO Identity Providers
	IdentityProvider *postgres.IdentityProviderRepository
	// Federated identities (issuer + subject) bound to accounts
	UserIdentity *postgres.UserIdentityRepository
	// Trusts between organizations (RFC-058)
	OrgTrust *postgres.OrgTrustRepository

	// Domain-ownership verification (SSO P1, migration 000191)
	VerifiedDomain *postgres.VerifiedDomainRepository
	CTMonitorState *postgres.CTMonitorStateRepository
	Attribution    *postgres.AttributionRepository
	EASMDNS        *postgres.EASMDNSRepository
	VerifiedNames  *postgres.VerifiedDomainNameRepository
	// CI runs, trust configurations and the gate (RFC-051)
	CIRun *postgres.CIRunRepository
	// IngestReceipt stores the receipts of uploads and sensor runs (RFC-122).
	IngestReceipt *postgres.IngestReceiptRepository
	// IdempotencyKey is the durable Idempotency-Key store (RFC-122).
	IdempotencyKey *postgres.IdempotencyKeyRepository
	CodeScan       *postgres.CodeScanRepository
	CampaignJob    *postgres.CampaignJobRepository
	SCMApp         *postgres.SCMAppInstallationRepository
	EASMSummary    *postgres.EASMSummaryRepository
	// EASMLookalike stores lookalike watches and candidates (RFC-083).
	EASMLookalike *postgres.EASMLookalikeRepository
	// PageMonitor stores web page monitoring watches, snapshots and changes (RFC-138).
	PageMonitor *postgres.PageMonitorRepository
	// EASMNetworkSeed stores AS number and organization seeds (RFC-082).
	EASMNetworkSeed *postgres.EASMNetworkSeedRepository
	// EASMAddressAutoAdd remembers the patterns the address auto add wrote
	// (research/425).
	EASMAddressAutoAdd *postgres.EASMAddressAutoAddRepository
	// EASMDeclinedNetwork stores the networks an organization answered
	// "not ours" about on the Decisions card (research/425).
	EASMDeclinedNetwork *postgres.EASMDeclinedNetworkRepository
	// AssetWebEvidence stores web assets' captures (RFC-081).
	AssetWebEvidence *postgres.AssetWebEvidenceRepository
	// EASMChange reads typed attack-surface changes and claims weekly digests (RFC-080).
	EASMChange *postgres.EASMChangeRepository

	// KEV Escalation
	KEVEscalator *postgres.KEVEscalator

	// Report Schedules
	ReportSchedule *postgres.ReportScheduleRepository

	// Per-user customizable dashboards (RFC-021, migration 000218)
	UserDashboard *postgres.UserDashboardRepository
	SavedView     *postgres.SavedViewRepository

	// Asset Dedup (RFC-001)
	AssetDedup *postgres.AssetDedupRepository

	// Asset identity model: identifiers each asset was seen with
	AssetIdentifier       *postgres.AssetIdentifierRepository
	AssetIdentityBackfill *postgres.AssetIdentityBackfillRepository

	// Priority Classification (RFC-004)
	PriorityRule  *postgres.PriorityRuleRepository
	PriorityAudit *postgres.PriorityAuditRepository
	EPSSAdapter   *postgres.EPSSAdapter
	KEVAdapter    *postgres.KEVAdapter

	// Indicators of Compromise (B6 runtime loop, migration 000156)
	IOC *postgres.IOCRepository

	// Validation evidence (CTEM Stage-4, migration 000178)
	ValidationEvidence      *postgres.ValidationEvidenceRepository
	FindingRetest           *postgres.FindingRetestRepository
	FindingRetestCheck      *postgres.FindingRetestCheckRepository
	FindingEvidence         *postgres.FindingEvidenceRepository
	FindingSLARestart       *postgres.FindingSLARestartRepository
	NavPin                  *postgres.NavPinRepository
	FindingAcceptanceExpiry *postgres.FindingAcceptanceExpiryRepository
	// FindingMaterialChange: standing decisions for the material-change
	// controller (RFC-111).
	FindingMaterialChange *postgres.FindingMaterialChangeRepository
	FindingDecisionKeep   *postgres.FindingDecisionKeepRepository

	// Runtime-telemetry reads for Stage-4 detection correlation
	// (migration 000203)
	TelemetryProbe *postgres.TelemetryProbeRepository

	// SCIM provisioning bearer tokens (RFC-009, migration 000179)
	ScimToken *postgres.ScimTokenRepository

	// SCIM groups (RFC-009 Phase 9c, migration 000180)
	ScimGroup *postgres.ScimGroupRepository

	// SAML SP config (RFC-009 Phase 9d, migration 000182)
	SAMLProvider *postgres.SAMLProviderRepository

	// Admin-console SSO changes awaiting an owner (RFC-022, migration 000273)
	SSOChange *postgres.SSOChangeRepository
}

// NewRepositories initializes all repositories.
func NewRepositories(db *postgres.DB) *Repositories {
	r := newRepositories(db)
	r.AssetIdentifier = postgres.NewAssetIdentifierRepository(db, r.Asset)
	r.AssetIdentityBackfill = postgres.NewAssetIdentityBackfillRepository(db)
	return r
}

func newRepositories(db *postgres.DB) *Repositories {
	return &Repositories{
		// Core
		User:   postgres.NewUserRepository(db),
		Tenant: postgres.NewTenantRepository(db),
		Audit:  postgres.NewAuditRepository(db),

		// Assets & Components
		Asset:                   postgres.NewAssetRepository(db),
		RepoExt:                 postgres.NewRepositoryExtensionRepository(db),
		RepoIdentity:            postgres.NewRepositoryIdentityRepository(db),
		Component:               postgres.NewComponentRepository(db),
		VEXStatement:            postgres.NewVEXStatementRepository(db),
		LicensePolicy:           postgres.NewLicensePolicyRepository(db),
		AssetGroup:              postgres.NewAssetGroupRepository(db),
		AssetType:               postgres.NewAssetTypeRepository(db),
		AssetTypeCat:            postgres.NewAssetTypeCategoryRepository(db),
		ScopeTarget:             postgres.NewScopeTargetRepository(db),
		ScopeExcl:               postgres.NewScopeExclusionRepository(db),
		AssetService:            postgres.NewAssetServiceRepository(db), // CTEM: Network services
		WebEndpoint:             postgres.NewWebEndpointRepository(db),
		Software:                postgres.NewSoftwareRepository(db),
		CVECorpus:               postgres.NewCVECorpusRepository(db),
		AdvisoryCards:           postgres.NewAdvisoryCardRepository(db),
		VulnEvent:               postgres.NewVulnEventRepository(db),
		ThreatAlert:             postgres.NewThreatAlertRepository(db),
		ThreatAlertResponse:     postgres.NewThreatAlertResponseRepository(db),
		SoftwareMatch:           postgres.NewSoftwareMatchRepository(db),
		AssetAttributeSources:   postgres.NewAssetAttributeSourceRepository(db),
		AssetFreshness:          postgres.NewAssetFreshnessRepository(db),
		AssetTechnology:         postgres.NewAssetTechnologyRepository(db),
		AssetTechnologyBackfill: postgres.NewAssetTechnologyBackfillRepository(db),
		AssetCoverage:           postgres.NewAssetCoverageRepository(db),
		AssetResolution:         postgres.NewAssetResolutionRepository(db),
		NameResolution:          postgres.NewNameResolutionRepository(db),
		AssetWildcardDNS:        postgres.NewAssetWildcardDNSRepository(db),
		AssetEnrichmentRequests: postgres.NewAssetEnrichmentRequestRepository(db),
		AssetChangeEvents:       postgres.NewAssetChangeEventRepository(db),
		DashboardFacts:          postgres.NewDashboardFactsRepository(db),
		DashboardWidget:         postgres.NewDashboardWidgetRepository(db),
		DashboardSnapshot:       postgres.NewDashboardSnapshotRepository(db),
		EASMPosture:             postgres.NewEASMPostureRepository(db),
		APISpec:                 postgres.NewAPISpecRepository(db),
		AssetStateHistory:       postgres.NewAssetStateHistoryRepository(db),      // CTEM: State change audit
		AssetRelationship:       postgres.NewAssetRelationshipRepository(db),      // CTEM: Asset topology graph
		RelationshipSuggestion:  postgres.NewRelationshipSuggestionRepository(db), // CTEM: Relationship suggestions
		ThreatModel:             postgres.NewThreatModelRepository(db),            // CTEM: Continuous threat models
		AttackerProfileReader:   postgres.NewAttackerProfileReader(db),            // CTEM: Attacker profiles (generation input)

		// Vulnerabilities & Findings
		Vulnerability:    postgres.NewVulnerabilityRepository(db),
		Finding:          postgres.NewFindingRepository(db),
		FindingComment:   postgres.NewFindingCommentRepository(db),
		CommentReaction:  postgres.NewCommentReactionRepository(db),
		FindingApproval:  postgres.NewFindingApprovalRepository(db),
		SeverityRequest:  postgres.NewSeverityRequestRepository(db),
		AssetRiskRequest: postgres.NewAssetRiskRequestRepository(db),
		FindingActivity:  postgres.NewFindingActivityRepository(db),
		ViaLabel:         postgres.NewViaLabelRepository(db),
		AITriage:         postgres.NewAITriageRepository(db),       // AI-powered vulnerability triage
		AITriageBudget:   postgres.NewAITriageBudgetRepository(db), // RFC-008 monthly LLM token budget
		TenantAISettings: postgres.NewTenantAISettingsRepository(db),
		AIAssistant:      postgres.NewAIAssistantRepository(db),
		AIAnalysis:       postgres.NewAIAnalysisRepository(db),
		AIMaskMaps:       postgres.NewAIMaskMapRepository(db),
		AIKnowledge:      postgres.NewAIKnowledgeRepository(db),
		DataFlow:         postgres.NewDataFlowRepository(db),              // Data flow traces
		FindingSource:    postgres.NewFindingSourceRepository(db),         // Finding source configuration
		FindingSourceCat: postgres.NewFindingSourceCategoryRepository(db), // Finding source categories

		// Exposures & Threat Intel
		Exposure:             postgres.NewExposureRepository(db),
		ExposureStateHistory: postgres.NewExposureStateHistoryRepository(db),
		ThreatIntel:          postgres.NewThreatIntelRepository(db),

		// Dashboard & Branch
		Dashboard: postgres.NewDashboardRepository(db.DB),
		Branch:    postgres.NewBranchRepository(db),

		// SLA & Integration
		// Pentest
		PentestCampaign:       postgres.NewPentestCampaignRepository(db),
		PentestCampaignMember: postgres.NewPentestCampaignMemberRepository(db),
		PentestCampaignGroups: postgres.NewPentestCampaignGroupGrantRepository(db),
		PentestSignoff:        postgres.NewPentestCampaignSignoffRepository(db),
		PentestSecret:         postgres.NewPentestCampaignSecretRepository(db),
		PentestRetest:         postgres.NewPentestRetestRepository(db),
		PentestTemplate:       postgres.NewPentestTemplateRepository(db),
		PentestReport:         postgres.NewPentestReportRepository(db),
		PentestReportTemplate: postgres.NewPentestReportTemplateRepository(db),
		PentestChecklistTpl:   postgres.NewPentestChecklistTemplateRepository(db),
		PentestChecklist:      postgres.NewPentestCampaignChecklistRepository(db),

		// Attachments
		Attachment: postgres.NewAttachmentRepository(db),

		// Compliance
		ComplianceFramework:  postgres.NewComplianceFrameworkRepository(db),
		ComplianceControl:    postgres.NewComplianceControlRepository(db),
		ComplianceAssessment: postgres.NewComplianceAssessmentRepository(db),
		ComplianceMapping:    postgres.NewComplianceMappingRepository(db),

		// Attack Simulation & Control Testing
		Simulation:    postgres.NewSimulationRepository(db),
		SimulationRun: postgres.NewSimulationRunRepository(db),
		ControlTest:   postgres.NewControlTestRepository(db),

		// Threat Actor Intelligence
		ThreatActor: postgres.NewThreatActorRepository(db),

		// Remediation Campaigns
		RemediationCampaign:       postgres.NewRemediationCampaignRepository(db),
		RemediationCampaignTicket: postgres.NewRemediationCampaignTicketRepository(db),
		TicketLink:                postgres.NewTicketLinkRepository(db),
		AssetRouteGroups:          postgres.NewAssetRouteGroupReader(db),
		RemediationTask:           postgres.NewRemediationTaskRepository(db),
		WorkItemSubscription:      postgres.NewWorkItemSubscriptionRepository(db),
		RemediationOwnerAccess:    postgres.NewRemediationOwnerAccessRepository(db),
		RemediationSuggestion:     postgres.NewRemediationSuggestionRepository(db),
		TicketMapping:             postgres.NewTicketMappingRepository(db),
		ImportMapping:             postgres.NewImportMappingRepository(db),
		TicketCreatePolicy:        postgres.NewTicketCreatePolicyRepository(db),
		TicketingSyncSettings:     postgres.NewTicketingSyncSettingsRepository(db),
		ConnectionStatus:          postgres.NewConnectionStatusRepository(db),
		JiraChanges:               postgres.NewJiraChangeRepository(db),
		TicketRoute:               postgres.NewTicketRouteRepository(db),
		FindingRemediationKey:     postgres.NewFindingRemediationKeyRepository(db),

		// Business Units
		BusinessUnit: postgres.NewBusinessUnitRepository(db),

		SLA:         postgres.NewSLAPolicyRepository(db),
		Integration: postgres.NewIntegrationRepository(db),
		// IntegrationSCMExt and IntegrationNotificationExt initialized after Integration

		Outbox:       postgres.NewOutboxRepository(db),
		OutboxEvent:  postgres.NewOutboxEventRepository(db),
		Notification: postgres.NewNotificationRepository(db),
		WorkMail:     postgres.NewWorkMailRepository(db),

		// Sensors & Commands
		Sensor:                 postgres.NewSensorRepository(db),
		SensorAPIKey:           postgres.NewSensorAPIKeyRepository(db),
		SensorSigningKey:       postgres.NewSensorSigningKeyRepository(db),
		SensorPairing:          postgres.NewSensorPairingRepository(db),
		SensorGrant:            postgres.NewSensorGrantRepository(db),
		CollectorAsset:         postgres.NewCollectorAssetRepository(db),
		SensorReach:            postgres.NewSensorReachRepository(db),
		SensorEvent:            postgres.NewSensorEventRepository(db),
		CommandEvent:           postgres.NewCommandEventRepository(db),
		SensorHeartbeatHistory: postgres.NewSensorHeartbeatHistoryRepository(db),
		CommandLog:             postgres.NewCommandLogRepository(db),
		RunLog:                 postgres.NewRunLogRepository(db),
		Command:                postgres.NewCommandRepository(db),
		ToolDurationStats:      postgres.NewToolDurationStatsRepository(db),
		SensorContentPolicy:    postgres.NewSensorContentPolicyRepository(db),
		SensorResult:           postgres.NewSensorResultRepository(db),
		IngestJob:              postgres.NewIngestJobRepository(db),
		IngestPayload:          postgres.NewIngestPayloadRepository(db),
		KEV:                    postgres.NewKEVLookup(db),
		IngestPolicyVersions:   postgres.NewIngestPolicyVersions(db),
		SourceRetirement:       postgres.NewSourceRetirementRepository(db),
		IngestReport:           postgres.NewIngestReportRepository(db),

		// Scan coverage rotation (RFC-007)
		ScanCoverage:   postgres.NewScanCoverageRepository(db),
		VAEvidence:     postgres.NewVAEvidenceRepository(db),
		ConnectorScope: postgres.NewConnectorScopeRepository(db),

		// Scan zones (RFC-023)
		ScanZone:            postgres.NewScanZoneRepository(db),
		ProxyPool:           postgres.NewProxyPoolRepository(db),
		ToolSourceKey:       postgres.NewToolSourceKeyRepository(db),
		EdgeLink:            postgres.NewEdgeLinkRepository(db),
		CommandSecretGrant:  postgres.NewCommandSecretGrantRepository(db),
		ScanWindowPolicy:    postgres.NewScanWindowPolicyRepository(db),
		LifecycleSubStatus:  postgres.NewLifecycleSubStatusRepository(db),
		LifecycleScheme:     postgres.NewLifecycleSchemeRepository(db),
		ScanWindowOverride:  postgres.NewScanWindowOverrideRepository(db),
		ScanWindowAsset:     postgres.NewScanWindowAssetRepository(db),
		ContentPack:         postgres.NewContentPackRepository(db),
		PlatformContentPack: postgres.NewPlatformContentPackRepository(db),
		ContentCatalog:      postgres.NewContentCatalogRepository(db),

		// Scanning
		ScanProfile:      postgres.NewScanProfileRepository(db),
		Tool:             postgres.NewToolRepository(db),
		ToolCategory:     postgres.NewToolCategoryRepository(db),
		Capability:       postgres.NewCapabilityRepository(db),
		ToolCapability:   postgres.NewToolCapabilityRepository(db),
		TenantToolConfig: postgres.NewTenantToolConfigRepository(db),
		Scan:             postgres.NewScanRepository(db),
		ScanSelector:     postgres.NewScanSelectorRepository(db),
		ScannerTemplate:  postgres.NewScannerTemplateRepository(db),
		ContentSource:    postgres.NewContentSourceRepository(db),
		SecretStore:      postgres.NewSecretStoreRepository(db),

		// ScanRuns
		ScanWorkflow:     postgres.NewScanWorkflowRepository(db),
		ScanRun:          postgres.NewScanRunRepository(db),
		ScanWorkflowStep: postgres.NewScanWorkflowStepRepository(db),
		StepRun:          postgres.NewStepRunRepository(db),

		// Workflows
		Workflow:         postgres.NewAutomationRepository(db),
		WorkflowNode:     postgres.NewAutomationNodeRepository(db),
		WorkflowEdge:     postgres.NewAutomationEdgeRepository(db),
		WorkflowRun:      postgres.NewAutomationRunRepository(db),
		WorkflowNodeRun:  postgres.NewAutomationRunStepRepository(db),
		WorkflowVersion:  postgres.NewAutomationVersionRepository(db),
		WorkflowDelivery: postgres.NewAutomationDeliveryRepository(db),

		// Suppressions
		Suppression:        postgres.NewSuppressionRepository(db),
		FindingCorrelation: postgres.NewFindingCorrelationRepository(db),
		ComplianceChecks:   postgres.NewComplianceCheckRepository(db),
		FindingIssueLinks:  postgres.NewFindingIssueLinkRepository(db),

		// Access Control
		Group:             postgres.NewGroupRepository(db),
		GroupRoleBinding:  postgres.NewGroupRoleBindingRepository(db),
		ServiceAccount:    postgres.NewServiceAccountRepository(db),
		AccessControl:     postgres.NewAccessControlRepository(db),
		DataScope:         postgres.NewDataScopeRepository(db),
		MemberLifecycle:   postgres.NewMemberLifecycleRepository(db),
		SSOEnforcement:    postgres.NewSSOEnforcementRepository(db),
		OwnershipTransfer: postgres.NewOwnershipTransferRepository(db),
		Role:              postgres.NewRoleRepository(db),
		RolePermission:    postgres.NewPermissionRepository(db),

		// Session (raw *sql.DB required)
		Session:      postgres.NewSessionRepository(db.DB),
		EntryMarks:   postgres.NewSessionOrganizationMarks(db.DB),
		RefreshToken: postgres.NewRefreshTokenRepository(db.DB),
		UserMFA:      postgres.NewUserMFARepository(db),
		MFAAccess:    postgres.NewMFAAccessRepository(db),

		// Admin (Platform Admin)
		Admin:              postgres.NewAdminRepository(db),
		SignupPolicy:       postgres.NewSignupPolicyRepository(db),
		JoinRequest:        postgres.NewJoinRequestRepository(db),
		AccountDeletion:    postgres.NewAccountDeletionRepository(db),
		PlatformSetting:    postgres.NewPlatformSettingRepository(db),
		ScanPolicy:         postgres.NewScanPolicyRepository(db),
		ScanApproval:       postgres.NewScanApprovalRepository(db),
		AccessRequest:      postgres.NewAccessRequestRepository(db),
		SignupEvent:        postgres.NewSignupEventRepository(db),
		Limits:             postgres.NewLimitsRepository(db),
		IdleLifecycle:      postgres.NewIdleLifecycleRepository(db),
		OrganizationStatus: postgres.NewOrganizationStatusRepository(db),
		AdminAuditLog:      postgres.NewAuditLogRepository(db),
		SupportAccess:      postgres.NewSupportAccessRepository(db),
		SupportRead:        postgres.NewSupportReadRepository(db),
		SecurityOverview:   postgres.NewSecurityOverviewRepository(db),
		AdminOrg:           postgres.NewAdminOrganizationRepository(db),
		AdminConsole:       postgres.NewAdminConsoleRepository(db),
		AdminFactor:        postgres.NewAdminFactorRepository(db),
		PlatformIdP:        postgres.NewPlatformIdPRepository(db),

		// Target Mappings
		TargetMapping: postgres.NewTargetMappingRepository(db),

		// API Keys & Webhooks
		APIKey:   postgres.NewAPIKeyRepository(db),
		MCPOAuth: postgres.NewMCPOAuthRepository(db),

		// Licensing (modules from database)
		Module:       postgres.NewModuleRepository(db),
		TenantModule: postgres.NewTenantModuleRepository(db),

		// SSO Identity Providers
		IdentityProvider:    postgres.NewIdentityProviderRepository(db),
		UserIdentity:        postgres.NewUserIdentityRepository(db),
		OrgTrust:            postgres.NewOrgTrustRepository(db),
		VerifiedDomain:      postgres.NewVerifiedDomainRepository(db),
		CTMonitorState:      postgres.NewCTMonitorStateRepository(db),
		Attribution:         postgres.NewAttributionRepository(db),
		EASMDNS:             postgres.NewEASMDNSRepository(db),
		VerifiedNames:       postgres.NewVerifiedDomainNameRepository(db),
		CIRun:               postgres.NewCIRunRepository(db),
		IngestReceipt:       postgres.NewIngestReceiptRepository(db),
		IdempotencyKey:      postgres.NewIdempotencyKeyRepository(db),
		CampaignJob:         postgres.NewCampaignJobRepository(db),
		CodeScan:            postgres.NewCodeScanRepository(db),
		SCMApp:              postgres.NewSCMAppInstallationRepository(db),
		EASMSummary:         postgres.NewEASMSummaryRepository(db),
		EASMLookalike:       postgres.NewEASMLookalikeRepository(db),
		PageMonitor:         postgres.NewPageMonitorRepository(db),
		EASMNetworkSeed:     postgres.NewEASMNetworkSeedRepository(db),
		EASMAddressAutoAdd:  postgres.NewEASMAddressAutoAddRepository(db),
		EASMDeclinedNetwork: postgres.NewEASMDeclinedNetworkRepository(db),
		AssetWebEvidence:    postgres.NewAssetWebEvidenceRepository(db),
		EASMChange:          postgres.NewEASMChangeRepository(db),

		// KEV Escalation
		KEVEscalator: postgres.NewKEVEscalator(db),

		// Report Schedules
		ReportSchedule: postgres.NewReportScheduleRepository(db),

		// Per-user customizable dashboards (RFC-021)
		UserDashboard: postgres.NewUserDashboardRepository(db),
		SavedView:     postgres.NewSavedViewRepository(db),

		// Asset Dedup (RFC-001)
		AssetDedup: postgres.NewAssetDedupRepository(db),

		// Priority Classification (RFC-004)
		PriorityRule:  postgres.NewPriorityRuleRepository(db),
		PriorityAudit: postgres.NewPriorityAuditRepository(db),

		// B6 runtime loop — IOC catalog + match log (migration 000156).
		IOC: postgres.NewIOCRepository(db),

		// Validation evidence (CTEM Stage-4, migration 000178).
		ValidationEvidence:      postgres.NewValidationEvidenceRepository(db),
		FindingRetest:           postgres.NewFindingRetestRepository(db),
		FindingRetestCheck:      postgres.NewFindingRetestCheckRepository(db),
		FindingEvidence:         postgres.NewFindingEvidenceRepository(db),
		FindingSLARestart:       postgres.NewFindingSLARestartRepository(db),
		NavPin:                  postgres.NewNavPinRepository(db),
		FindingAcceptanceExpiry: postgres.NewFindingAcceptanceExpiryRepository(db),
		FindingMaterialChange:   postgres.NewFindingMaterialChangeRepository(db),
		FindingDecisionKeep:     postgres.NewFindingDecisionKeepRepository(db),

		// Runtime-telemetry reads for detection correlation (migration 000203).
		TelemetryProbe: postgres.NewTelemetryProbeRepository(db),

		// SCIM provisioning bearer tokens (RFC-009, migration 000179).
		ScimToken: postgres.NewScimTokenRepository(db),

		// SCIM groups (RFC-009 Phase 9c, migration 000180).
		ScimGroup: postgres.NewScimGroupRepository(db),

		// SAML SP config (RFC-009 Phase 9d, migration 000182).
		SAMLProvider: postgres.NewSAMLProviderRepository(db),

		// Admin-console SSO changes awaiting an owner (migration 000273).
		SSOChange: postgres.NewSSOChangeRepository(db),
	}
}

// InitIntegrationExtensions initializes integration extension repositories.
// Must be called after NewRepositories.
func (r *Repositories) InitIntegrationExtensions(db *postgres.DB) {
	r.IntegrationSCMExt = postgres.NewIntegrationSCMExtensionRepository(db, r.Integration)
	r.IntegrationNotificationExt = postgres.NewIntegrationNotificationExtensionRepository(db, r.Integration)
}

// UseAdminDB moves the repositories of the platform console's identity tables
// (admin_users, admin_credentials, admin_sessions, the platform identity
// provider and its login states, the console's passkeys and recovery codes) to
// adminDB, the DB_ADMIN_USER pool. With one pool it is the same database
// handle.
func (r *Repositories) UseAdminDB(adminDB *postgres.DB) {
	r.AdminDB = adminDB
	r.Admin = postgres.NewAdminRepository(adminDB)
	r.AdminConsole = postgres.NewAdminConsoleRepository(adminDB)
	r.PlatformIdP = postgres.NewPlatformIdPRepository(adminDB)
	r.AdminFactor = postgres.NewAdminFactorRepository(adminDB)
}

// adminDBOf is the console identity pool, or db when none was set up.
func adminDBOf(r *Repositories, db *postgres.DB) *postgres.DB {
	if r != nil && r.AdminDB != nil {
		return r.AdminDB
	}
	return db
}
