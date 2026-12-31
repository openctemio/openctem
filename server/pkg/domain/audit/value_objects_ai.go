package audit

// AI triage organization settings (docs/architecture/ai-triage.md).

const (
	// ActionAISettingsUpdated records an organization administrator turning
	// AI triage on (consent to send finding content to the AI provider) or
	// off.
	ActionAISettingsUpdated Action = "ai_settings.updated"
	// ActionAISettingsTested records a "test connection" of the organization's
	// own AI provider (no finding data is sent).
	ActionAISettingsTested Action = "ai_settings.tested"
	// ActionAISettingsOptInMigrated records the upgrade keeping AI triage on
	// for an organization that already used it before consent existed.
	ActionAISettingsOptInMigrated Action = "ai_settings.opt_in_migrated"
	// ActionAIMaskingUpdated records a change of the organization's AI
	// masking policy (docs/architecture/ai-context-masking.md); a change that
	// masks less is flagged in the metadata.
	ActionAIMaskingUpdated Action = "ai_settings.masking_updated"
	// ActionAIAutoTriageUpdated records a change of the organization's
	// automatic AI triage policy; a loosening (on, more severities) is
	// audited high and flagged in the metadata.
	ActionAIAutoTriageUpdated Action = "ai_settings.auto_triage_updated"
	// ActionAIMaskingPreviewed records an administrator previewing the masked
	// context the AI would get for one finding.
	ActionAIMaskingPreviewed Action = "ai_settings.masking_previewed"
	// ActionAIRealDataAllowed records an administrator letting the
	// organization's own AI model get unmasked data at one address;
	// ActionAIRealSecretsAllowed the second choice, secret values too.
	ActionAIRealDataAllowed    Action = "ai_settings.real_data_allowed"
	ActionAIRealSecretsAllowed Action = "ai_settings.real_secrets_allowed"
	// ActionAIRealDataStopped records either choice being turned off.
	ActionAIRealDataStopped Action = "ai_settings.real_data_stopped"
	// ActionAIEvidenceAllowed records an administrator letting one AI
	// connection get what scanners recorded; ActionAIEvidenceStopped its end.
	ActionAIEvidenceAllowed Action = "ai_settings.evidence_allowed"
	ActionAIEvidenceStopped Action = "ai_settings.evidence_stopped"
)

// ActionAILooseningRefused records that somebody who may only tighten AI settings
// tried to loosen one, once a minute with how often.
const ActionAILooseningRefused Action = "ai_settings.loosening_refused"

var _ = registerActions("ai_settings", map[Action]Severity{
	ActionAISettingsUpdated:       SeverityCritical,
	ActionAISettingsTested:        SeverityLow,
	ActionAISettingsOptInMigrated: SeverityHigh,
	ActionAIMaskingUpdated:        SeverityHigh,
	ActionAIMaskingPreviewed:      SeverityLow,
	ActionAIRealDataAllowed:       SeverityCritical,
	ActionAIRealSecretsAllowed:    SeverityCritical,
	ActionAIRealDataStopped:       SeverityMedium,
	ActionAIEvidenceAllowed:       SeverityCritical,
	ActionAIEvidenceStopped:       SeverityMedium,
	ActionAIAutoTriageUpdated:     SeverityMedium,
	ActionAILooseningRefused:      SeverityMedium,
})

// Per-use-case AI settings (docs/architecture/ai-use-cases.md).
const (
	// ActionAIUseCaseUpdated records a change of one AI use case's mode,
	// data class ceiling or minimum confidence. A loosening (auto-apply on,
	// ceiling above internal, lower confidence while auto-applying) is
	// audited critical.
	ActionAIUseCaseUpdated Action = "ai_use_case.updated"
	// ActionAIUseCaseDowngraded records the automatic fall-back of a use
	// case from auto-apply to suggest, after people overrode its results.
	ActionAIUseCaseDowngraded Action = "ai_use_case.downgraded"
)

var _ = registerActions("ai_use_case", map[Action]Severity{
	ActionAIUseCaseUpdated:    SeverityMedium,
	ActionAIUseCaseDowngraded: SeverityHigh,
})

// The organization's switch and limits on changes AI agents make without a
// person (docs/architecture/ai-autonomy.md).
const (
	// ActionAIAutonomyUpdated records a change of the limits. A loosening
	// (a limit raised or removed) is audited critical.
	ActionAIAutonomyUpdated Action = "ai_autonomy.updated"
	// ActionAIAutonomyPaused records that automatic changes were stopped.
	ActionAIAutonomyPaused Action = "ai_autonomy.paused"
	// ActionAIAutonomyResumed records that automatic changes were allowed
	// again (a loosening, audited critical).
	ActionAIAutonomyResumed Action = "ai_autonomy.resumed"
)

var _ = registerActions("ai_autonomy", map[Action]Severity{
	ActionAIAutonomyUpdated: SeverityMedium,
	ActionAIAutonomyPaused:  SeverityHigh,
	ActionAIAutonomyResumed: SeverityCritical,
})
