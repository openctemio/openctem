package audit

// CI runner identity and the CI gate (docs/rfcs/RFC-051-ci-runner-identity-and-gate.md).

const (
	ActionCITrustConfigCreated Action = "ci_trust_config.created"
	ActionCITrustConfigUpdated Action = "ci_trust_config.updated"
	ActionCITrustConfigDeleted Action = "ci_trust_config.deleted"
	// ActionCINewRepositoriesDecided records an administrator approving,
	// blocking or unblocking new repositories of an all-projects trust.
	ActionCINewRepositoriesDecided Action = "ci_trust_config.new_repositories_decided"
	// ActionCIRepositoryAutoApproved records a project an all-projects trust
	// accepted automatically (new projects are not held for approval).
	ActionCIRepositoryAutoApproved Action = "ci_trust_config.repository_auto_approved"

	// ActionCISettingsUpdated records a change of the tenant's CI settings
	// (OIDC required for CI results).
	ActionCISettingsUpdated Action = "ci_settings.updated"
	// ActionCIRunnerKeyRefused records a CI sensor's key refused because the
	// organization requires OIDC for CI (at most once per sensor every ten
	// minutes).
	ActionCIRunnerKeyRefused Action = "ci_run.runner_key_refused"

	// ActionCIRunTokenIssued records a CI job's OIDC token exchanged for a
	// run upload token (repository, actor, scan run id; never a token).
	ActionCIRunTokenIssued Action = "ci_run.token_issued"
	// ActionCIRunTokenRefused records a verified CI token that no trust
	// configuration admitted, or a replayed one.
	ActionCIRunTokenRefused Action = "ci_run.token_refused"
	// ActionCIRunResultsUploaded records a report a run uploaded (counts and
	// tool label; never finding content).
	ActionCIRunResultsUploaded Action = "ci_run.results_uploaded"
	// ActionCIRunSecretsFound records the new secrets a run found and who was
	// told (a count; never a secret, its type or where it is).
	ActionCIRunSecretsFound Action = "ci_run.secrets_found"
	// ActionCIRunEvaluated records a gate verdict.
	ActionCIRunEvaluated Action = "ci_run.evaluated"
	// ActionCIRunRejudged records a decision in the platform re-judging a
	// stored run into a new verdict revision.
	ActionCIRunRejudged Action = "ci_run.rejudged"
	// ActionCIReopenPaused records the circuit breaker pausing one person's
	// reopens.
	ActionCIReopenPaused Action = "ci_settings.reopen_paused"
	// ActionCIReopenResumed records an owner resuming one person's reopens
	// (their held reopens are released).
	ActionCIReopenResumed Action = "ci_settings.reopen_resumed"
	// ActionCIRepoExceptionsRequested records suppression requests a
	// repository's .openctem.yml made (pending approval).
	ActionCIRepoExceptionsRequested Action = "ci_run.exceptions_requested"

	// ActionCodeScanSettingsUpdated records a change of the tenant's code
	// scanning template or of a repository's settings (reset included).
	ActionCodeScanSettingsUpdated Action = "code_scan_settings.updated"
	// ActionCodeScanRebaselineRequested records a person asking for a new
	// full scan of a repository's protected branches.
	ActionCodeScanRebaselineRequested Action = "code_scan.rebaseline_requested"

	ActionCIGatePolicyCreated Action = "ci_gate_policy.created"
	ActionCIGatePolicyUpdated Action = "ci_gate_policy.updated"
	ActionCIGatePolicyDeleted Action = "ci_gate_policy.deleted"
	// ActionCIGatePolicyLoosened: a policy change lets findings pass that
	// failed before (logged with the created/updated/deleted event).
	ActionCIGatePolicyLoosened Action = "ci_gate_policy.loosened"

	// A repository's gate baseline: recorded (its open findings stop
	// blocking default-branch runs) or removed.
	ActionCIGateBaselineSet     Action = "ci_gate_baseline.set"
	ActionCIGateBaselineDeleted Action = "ci_gate_baseline.deleted"

	// Break-glass: created, revoked, and each time it lets a failing run pass.
	ActionCIGateOverrideCreated Action = "ci_gate_override.created"
	ActionCIGateOverrideRevoked Action = "ci_gate_override.revoked"
	ActionCIGateOverrideUsed    Action = "ci_gate_override.used"

	// ActionCIPipelineCreated records a new CI pipeline (the first verified
	// run of a workflow file of a repository).
	ActionCIPipelineCreated Action = "ci_pipeline.created"
	// ActionCIPipelinesRevoked records the scan workflows of a trust
	// configuration revoked because it was disabled, deleted or re-pointed.
	ActionCIPipelinesRevoked Action = "ci_pipeline.revoked"
	// ActionCIPipelineRetired records an administrator retiring a scan workflow
	// and the findings only it reported closing as source retired.
	ActionCIPipelineRetired Action = "ci_pipeline.retired"
	// ActionCIStaleSourceFindings records findings only a stale CI pipeline
	// reported moving to not observed (source stale).
	ActionCIStaleSourceFindings Action = "ci_pipeline.stale_source_findings"
	// A repository marked, or no longer marked, as expected to be covered.
	ActionCICoverageExpected   Action = "ci_coverage.expected"
	ActionCICoverageUnexpected Action = "ci_coverage.unexpected"

	// SCM app installations used to post CI checks and pull request comments
	// (RFC-077): bound to the organization, removed, or changed on the code
	// host (suspended, deleted).
	ActionSCMAppInstalled     Action = "scm_app.installed"
	ActionSCMAppRemoved       Action = "scm_app.removed"
	ActionSCMAppStatusChanged Action = "scm_app.status_changed"
)

// Resource types of the CI actions.
const (
	ResourceTypeCITrustConfig  ResourceType = "ci_trust_config"
	ResourceTypeCIRun          ResourceType = "ci_run"
	ResourceTypeCIGatePolicy   ResourceType = "ci_gate_policy"
	ResourceTypeCIGateBaseline ResourceType = "ci_gate_baseline"
	ResourceTypeCodeScan       ResourceType = "code_scan"
	ResourceTypeCIGateOverride ResourceType = "ci_gate_override"
	ResourceTypeCIPipeline     ResourceType = "ci_pipeline"
	ResourceTypeCISettings     ResourceType = "ci_settings"
	ResourceTypeSCMApp         ResourceType = "scm_app_installation"
)

var _ = registerActions("ci", map[Action]Severity{
	ActionCITrustConfigCreated:        SeverityHigh,
	ActionCITrustConfigUpdated:        SeverityHigh,
	ActionCINewRepositoriesDecided:    SeverityHigh,
	ActionCIRepositoryAutoApproved:    SeverityMedium,
	ActionCITrustConfigDeleted:        SeverityMedium,
	ActionCISettingsUpdated:           SeverityMedium,
	ActionCIRunnerKeyRefused:          SeverityMedium,
	ActionCIRunTokenIssued:            SeverityLow,
	ActionCIRunTokenRefused:           SeverityMedium,
	ActionCIRunResultsUploaded:        SeverityLow,
	ActionCIRunEvaluated:              SeverityLow,
	ActionCIRunSecretsFound:           SeverityHigh,
	ActionCIRunRejudged:               SeverityHigh,
	ActionCIReopenPaused:              SeverityHigh,
	ActionCIReopenResumed:             SeverityHigh,
	ActionCIRepoExceptionsRequested:   SeverityMedium,
	ActionCIGatePolicyCreated:         SeverityMedium,
	ActionCIGatePolicyUpdated:         SeverityMedium,
	ActionCIGatePolicyDeleted:         SeverityMedium,
	ActionCIGatePolicyLoosened:        SeverityHigh,
	ActionCIGateBaselineSet:           SeverityHigh,
	ActionCIGateBaselineDeleted:       SeverityMedium,
	ActionCIGateOverrideCreated:       SeverityHigh,
	ActionCIGateOverrideRevoked:       SeverityMedium,
	ActionCIGateOverrideUsed:          SeverityHigh,
	ActionCIPipelineCreated:           SeverityLow,
	ActionCIPipelinesRevoked:          SeverityMedium,
	ActionCIPipelineRetired:           SeverityHigh,
	ActionCIStaleSourceFindings:       SeverityLow,
	ActionCICoverageExpected:          SeverityLow,
	ActionCICoverageUnexpected:        SeverityLow,
	ActionSCMAppInstalled:             SeverityHigh,
	ActionSCMAppRemoved:               SeverityMedium,
	ActionSCMAppStatusChanged:         SeverityMedium,
	ActionCodeScanSettingsUpdated:     SeverityMedium,
	ActionCodeScanRebaselineRequested: SeverityLow,
})

func init() {
	for _, r := range []ResourceType{ResourceTypeCITrustConfig, ResourceTypeCIRun, ResourceTypeCIGatePolicy, ResourceTypeCIGateBaseline, ResourceTypeCIGateOverride, ResourceTypeCIPipeline, ResourceTypeCISettings, ResourceTypeSCMApp, ResourceTypeCodeScan} {
		configResourceTypes[r] = struct{}{}
	}
}
