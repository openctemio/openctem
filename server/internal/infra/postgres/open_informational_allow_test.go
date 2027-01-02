package postgres

// Why a place that asks for open findings does not separate the informational
// ones.
const (
	openDefinition  = "says what open (or held, due, exploited) means; the caller applies the informational split"
	openScoring     = "priority scoring reads or rewrites every open finding, informational ones included: each needs a class"
	openDeadline    = "deadline work: acts on every finding that has a deadline, informational or not"
	openRecord      = "reads or changes the findings themselves (matching, linking, backfill, merge, triggers); shows no open count"
	openRules       = "a policy or rule preview reasons over every open finding and applies its own severity and class tests"
	openCve         = "lists a CVE, component or software version whole: every open finding of it, informational or not"
	openSeverity    = "gives its figure per severity or lists rows with their severity, so informational is visible as such"
	openAsset       = "counts every open finding of an asset for risk, ownership or scope handling; not the headline open figure"
	openBreakdown   = "a view over every open finding the caller asks for (source, group, pentest, support, path); not the headline figure"
	openKev         = "known-exploited findings are ranked P0 or P1, which informational never is"
	openTotal       = "keeps the old meaning of its fields (every open finding); the open figures beside them come from GetOpenFigures"
	openHelper      = "selects openFigureColumns, which separates with InformationalSQL and WorkSQL"
	openWidget      = "reads the filter it is given; the widgets service sets Work (informational apart) in widgets/open_work.go"
	openJewels      = "a crown jewel is exposed only by the priority classes asked for (P0 and P1 unless the widget says otherwise)"
	openFixtime     = "fix times of closed findings, not a count of open ones"
	openOutofscope  = "counts out-of-scope findings, which are said on their own line"
	openSnapshotRun = "decides which organizations are due and runs daySnapshotSQL; it counts nothing itself"
	openBucounters  = "stored business-unit counters of every open finding; the screens read ScopedFindingCounts"
	openHasany      = "asset filter or flag for having any open finding: an asset with only informational findings does have findings"
	openPosture     = "exposure points by severity; informational severities carry no points"
	openMcpdefault  = "the assistant's default leaves informational findings out of the open list and says so here"
	openMcplist     = "goes through the assistant's finding list, whose default leaves informational findings out and says so"
	openProcess     = "process figures (unassigned, time to assign) over every open finding"
)

// openWithoutInformational lists, as "file:declaration" relative to server/,
// the places that ask for open findings and rightly do not separate the
// informational ones, each with why.
var openWithoutInformational = map[string]string{
	"internal/infra/postgres/asset_group_breakdown.go:AssetGroupRepository.GroupBreakdown":                            openSeverity,
	"internal/infra/controller/sla_overdue_notices.go:SLAEscalationController.tellOverdue":                            openDeadline,
	"internal/infra/controller/sla_overdue_notices.go:overdueForNoticeSQL":                                            openDeadline,
	"internal/infra/http/handler/mcp_work_left.go:leftQueues":                                                         openMcplist,
	"internal/infra/postgres/component_finding_cond.go:openPackageFindingCond":                                        "a condition, not a count: the package figures that use it count critical to low only",
	"internal/infra/postgres/ctem_cycle_metrics_repository.go:CTEMCycleMetricsRepository.computeOpenAtClose":          "counts P0 and P1 only, and a finding of those classes is never informational",
	"pkg/domain/vulnerability/finding_reviewer.go:ReopenSQL":                                                          openRecord,
	"internal/app/finding/control_lowering.go:PriorityClassificationService.PreviewControlLowering":                   "counts what the end of the notice period changes on every open finding, as the apply does",
	"internal/infra/postgres/finding_control_lowering.go:openOnControlledAssetIDsSQL":                                 "ids the notice-period counts classify, every severity as the apply does",
	"internal/infra/postgres/control_lowering_repository.go:secretOnControlledAssetSQL":                               "an existence check that only queues a reclassification",
	"pkg/domain/vulnerability/overdue.go:OverdueSQL":                                                                  "a condition on the due date, not a count: the queries that use it set what they count",
	"pkg/domain/vulnerability/overdue.go:PastDueSQL":                                                                  "a condition on the due date, not a count: the queries that use it set what they count",
	"pkg/domain/vulnerability/overdue.go:SLAStatusSQL":                                                                "a condition on the due date, not a count: the queries that use it set what they count",
	"internal/app/finding/asset_risk_governance.go:AssetRiskGovernance.simulate":                                      openRules,
	"internal/app/finding/priority_preview.go:PriorityClassificationService.PreviewOwnershipFloor":                    openRules,
	"internal/infra/controller/sla_escalation.go:breachSelectUpdateQuery":                                             openDeadline,
	"internal/infra/controller/sla_escalation.go:warningSelectUpdateQuery":                                            openDeadline,
	"internal/infra/http/handler/assistant_asset_tools.go:MCPHandler.sessionAssetFindings":                            openMcplist,
	"internal/infra/http/handler/assistant_finding_tools.go:MCPHandler.sessionFindingStats":                           openMcpdefault,
	"internal/infra/http/handler/assistant_finding_tools.go:applyListDefault":                                         openMcpdefault,
	"internal/infra/http/handler/mcp_my_work.go:MCPHandler.workFindings":                                              openMcplist,
	"internal/infra/postgres/asset_merge_plan.go:assetMergeSpecialRefs":                                               openRecord,
	"internal/infra/postgres/asset_merge_plan.go:mergeDashboardFacts":                                                 openRecord,
	"internal/infra/postgres/asset_repository.go:AssetRepository.ListAllNodes":                                        openAsset,
	"internal/infra/postgres/asset_repository.go:AssetRepository.buildWhereClause":                                    openHasany,
	"internal/infra/postgres/asset_risk_queue_repository.go:AssetRiskQueueRepository.RefreshRollups":                  openAsset,
	"internal/infra/postgres/asset_risk_queue_repository.go:AssetRiskQueueRepository.TopContributors":                 openAsset,
	"internal/infra/postgres/asset_technology_software.go:AssetTechnologyRepository.OpenSoftwareFindings":             openCve,
	"internal/infra/postgres/branch_repository.go:branchPresenceCTE":                                                  openRecord,
	"internal/infra/postgres/business_unit_repository.go:BusinessUnitRepository.RecalculateCounts":                    openBucounters,
	"internal/infra/postgres/cve_exposure_list_repository.go:FindingRepository.cveListDetails":                        openCve,
	"internal/infra/postgres/cve_exposure_list_repository.go:cveListStatement":                                        openCve,
	"internal/infra/postgres/cve_exposure_repository.go:FindingRepository.ListCVEExposureAssets":                      openCve,
	"internal/infra/postgres/cve_exposure_repository.go:FindingRepository.cveExposureComponents":                      openCve,
	"internal/infra/postgres/cve_exposure_repository.go:FindingRepository.cveExposureCounts":                          openCve,
	"internal/infra/postgres/cve_exposure_repository.go:FindingRepository.cveExposureSoftware":                        openCve,
	"internal/infra/postgres/cve_exposure_repository.go:FindingRepository.cveExposureSources":                         openCve,
	"internal/infra/postgres/dashboard_ctem_repository.go:DashboardWidgetRepository.CrownJewels":                      openJewels,
	"internal/infra/postgres/dashboard_day_snapshot.go:DashboardFactsRepository.DaySnapshotsDueForPlatform":           openSnapshotRun,
	"internal/infra/postgres/dashboard_day_snapshot.go:DashboardFactsRepository.WriteDaySnapshot":                     openSnapshotRun,
	"internal/infra/postgres/dashboard_repository.go:DashboardRepository.GetAllStats":                                 openTotal,
	"internal/infra/postgres/dashboard_repository.go:DashboardRepository.GetProcessMetrics":                           openProcess,
	"internal/infra/postgres/dashboard_widget_repository.go:DashboardWidgetRepository.CountOpen":                      openWidget,
	"internal/infra/postgres/dashboard_widget_repository.go:DashboardWidgetRepository.Days":                           openWidget,
	"internal/infra/postgres/dashboard_widget_repository.go:DashboardWidgetRepository.FixHist":                        openFixtime,
	"internal/infra/postgres/dashboard_widget_repository.go:DashboardWidgetRepository.OutOfScopeOpen":                 openOutofscope,
	"internal/infra/postgres/dashboard_widget_repository.go:DashboardWidgetRepository.Rank":                           openWidget,
	"internal/infra/postgres/dashboard_widget_repository.go:DashboardWidgetRepository.SLAWithin":                      openWidget,
	"internal/infra/postgres/easm_posture_repository.go:postureFactsQuery":                                            openPosture,
	"internal/infra/postgres/exploration_trigger_repository.go:openStatusArray":                                       openRecord,
	"internal/infra/postgres/finding_analytics_repository.go:FindingRepository.SourceBreakdown":                       openBreakdown,
	"internal/infra/postgres/finding_group_repository.go:FindingRepository.FindRelatedCVEs":                           openCve,
	"internal/infra/postgres/finding_group_repository.go:statusCountCols":                                             openBreakdown,
	"internal/infra/postgres/finding_issue_link_repository.go:FindingIssueLinkRepository.ReportedByOpenGroup":         openRecord,
	"internal/infra/postgres/finding_issue_link_repository.go:confirmVersionMatches":                                  openRecord,
	"internal/infra/postgres/finding_path_findings.go:FindingRepository.AttackPathFindings":                           openBreakdown,
	"internal/infra/postgres/finding_remediation_key_repository.go:FindingRemediationKeyRepository.SiblingKeySources": openRecord,
	"internal/infra/postgres/finding_remediation_key_repository.go:keySourceSelect":                                   openRecord,
	"internal/infra/postgres/finding_repository.go:FindingRepository.CountBySeverityForScan":                          openSeverity,
	"internal/infra/postgres/finding_repository.go:FindingRepository.CountOpenByAssetID":                              openAsset,
	"internal/infra/postgres/finding_repository.go:FindingRepository.KEVCriticalCountsByAsset":                        openKev,
	"internal/infra/postgres/finding_repository.go:FindingRepository.ListAffectedAssetsByVulnerabilityID":             openCve,
	"internal/infra/postgres/finding_repository.go:FindingRepository.ListOpenByAssetAfter":                            openRecord,
	"internal/infra/postgres/finding_repository.go:FindingRepository.ListUnrankedByAssetAfter":                        openScoring,
	"internal/infra/postgres/finding_repository.go:FindingRepository.PentestCountsByAsset":                            openAsset,
	"internal/infra/postgres/finding_repository.go:FindingRepository.queryFindingStats":                               openTotal,
	"internal/infra/postgres/finding_repository.go:findingStatsSelect":                                                openTotal,
	"internal/infra/postgres/finding_repository.go:openLens":                                                          openDefinition,
	"internal/infra/postgres/finding_repository_component_cves.go:FindingRepository.ListComponentCVEPairs":            openCve,
	"internal/infra/postgres/kev_escalation.go:kevFlag":                                                               openRecord,
	"internal/infra/postgres/open_figures.go:openFiguresQuery":                                                        openHelper,
	"internal/infra/postgres/pentest_campaign_stats.go:PentestCampaignRepository.GetWorkCountsByIDs":                  openBreakdown,
	"internal/infra/postgres/rule_suggestion_decisions.go:RuleSuggestionRepository.DecidedRules":                      openRules,
	"internal/infra/postgres/rule_suggestion_decisions.go:RuleSuggestionRepository.PriorityCounts":                    openRules,
	"internal/infra/postgres/rule_suggestion_findings.go:RuleSuggestionRepository.OpenFindingCount":                   openRules,
	"internal/infra/postgres/rule_suggestion_pipelines.go:RuleSuggestionRepository.OpenFindingsByAsset":               openRules,
	"internal/infra/postgres/rule_suggestion_pipelines.go:RuleSuggestionRepository.RepositoryOpenCounts":              openRules,
	"internal/infra/postgres/scope_flags_repository.go:countScopeFlagFindings":                                        openAsset,
	"internal/infra/postgres/scoring_repository.go:ScoringRepository.AnyRanked":                                       openScoring,
	"internal/infra/postgres/scoring_repository.go:ScoringRepository.EnqueueIntelChanges":                             openScoring,
	"internal/infra/postgres/scoring_repository.go:ScoringRepository.EnqueueReconcile":                                openScoring,
	"internal/infra/postgres/scoring_repository.go:ScoringRepository.EnqueueTenant":                                   openScoring,
	"internal/infra/postgres/scoring_repository.go:ScoringRepository.LastModelChange":                                 openScoring,
	"internal/infra/postgres/scoring_repository.go:ScoringRepository.RefreshFindingEPSS":                              openScoring,
	"internal/infra/postgres/scoring_repository.go:ScoringRepository.SavePriorities":                                  openScoring,
	"internal/infra/postgres/scoring_repository.go:ScoringRepository.StampVersion":                                    openScoring,
	"internal/infra/postgres/scoring_repository.go:ScoringRepository.enqueueFeedExploitationChanges":                  openScoring,
	"internal/infra/postgres/scoring_repository.go:beforeModelSQL":                                                    openScoring,
	"internal/infra/postgres/sla_repository.go:SLAPolicyRepository.PreviewDefault":                                    openRules,
	"internal/infra/postgres/software_package_writer.go:refreshRepositoryComponentCounts":                             openCve,
	"internal/infra/postgres/softwarematch_repository.go:SoftwareMatchRepository.OpenCVEsOnAssets":                    openCve,
	"internal/infra/postgres/softwarematch_repository.go:SoftwareMatchRepository.UpdateObservedVersion":               openRecord,
	"internal/infra/postgres/support_read_repository.go:SupportReadRepository.ListFindings":                           openSeverity,
	"internal/infra/postgres/support_read_repository.go:SupportReadRepository.Overview":                               openBreakdown,
	"internal/infra/postgres/support_read_repository.go:supportOpenStatuses":                                          openDefinition,
	"internal/infra/postgres/threat_alert_repository.go:ThreatAlertRepository.ActiveWindowVulns":                      openCve,
	"internal/infra/postgres/threat_alert_repository.go:ThreatAlertRepository.TenantsAffectedBy":                      openCve,
	"internal/infra/postgres/threat_alert_repository.go:ThreatAlertRepository.affectedAssets":                         openCve,
	"internal/infra/postgres/threat_model_repository.go:ThreatModelRepository.ListThreats":                            openBreakdown,
	"internal/infra/postgres/threatintel_repository.go:EPSSRepository.CountTenantOpenAboveScores":                     openCve,
	"internal/infra/postgres/threatintel_repository.go:KEVRepository.CountTenantOpenKEV":                              openKev,
	"internal/infra/postgres/threatintel_repository.go:openFindingStatusClause":                                       openDefinition,
	"internal/infra/postgres/ticket_create_policy_repository.go:TicketCreatePolicyRepository.Preview":                 openRules,
	"internal/infra/postgres/ticket_create_policy_repository.go:candidateSelect":                                      openRules,
	"internal/infra/postgres/validation_evidence_repository.go:ValidationEvidenceRepository.CoverageBySeverity":       openSeverity,
	"internal/infra/postgres/web_endpoint_finding_backfill.go:WebEndpointRepository.FindingEndpointTenants":           openRecord,
	"internal/infra/postgres/web_endpoint_finding_backfill.go:findingEndpointCandidatesSQL":                           openRecord,
	"internal/infra/postgres/web_endpoint_finding_backfill.go:findingEndpointOpen":                                    openDefinition,
	"internal/infra/postgres/web_endpoint_path_repository.go:openFinding":                                             openBreakdown,
	"internal/infra/postgres/work_mail_repository.go:dueSoonSQL":                                                      openDeadline,
	"internal/infra/postgres/work_mail_repository.go:overdueSQL":                                                      openDeadline,
	"pkg/domain/assetlist/fields.go:build":                                                                            openHasany,
	"pkg/domain/assetlist/fields.go:openFindingCountSQL":                                                              openHasany,
	"pkg/domain/assetlist/fields.go:openFindingsSQL":                                                                  openHasany,
	"pkg/domain/vulnerability/finding_lens.go:FindingLensStatuses":                                                    openDefinition,
	"pkg/domain/vulnerability/finding_lens.go:FindingLenses":                                                          openDefinition,
	"pkg/domain/vulnerability/kev.go:OpenKEVFindingSQL":                                                               openDefinition,
	"pkg/domain/vulnerability/repository.go:OpenDueSQL":                                                               openDefinition,
	"pkg/domain/vulnerability/status_sets.go:IsOpenStatus":                                                            openDefinition,
	"pkg/domain/vulnerability/status_sets.go:OpenStatusSQL":                                                           openDefinition,
	"pkg/domain/vulnerability/status_sets.go:OpenStatuses":                                                            openDefinition,
	"pkg/domain/vulnerability/verification_state.go:HeldNowSQL":                                                       openDefinition,
	"pkg/domain/vulnerability/verification_state.go:shownStateInSQL":                                                  openDefinition,
}
