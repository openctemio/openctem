package postgres

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// readsFindings matches SQL that reads the findings table.
var readsFindings = regexp.MustCompile(`(?is)\b(from|join)\s+findings\b`)

// findingRuleHelpers apply both rules of the findings list (data scope and
// pentest campaign visibility) in one call.
// aiAnswerVisibleCond is findingVisibleCond and more: what an AI wrote is hidden
// from a campaign's client too.
var findingRuleHelpers = map[string]bool{"findingVisibleCond": true, "findingVisibleSetCond": true, "findingViewerCond": true, "aiAnswerVisibleCond": true}

// scopeHelpers and pentestHelpers are the older per-rule helpers; a read
// that uses one of each applies both rules too.
var scopeHelpers = map[string]bool{
	"dataScopeCond": true, "dataScopeCondAt": true, "ScopeSQL": true, "ScopeProbeSQL": true, "AssigneeScopeSQL": true, "AssigneeScopeSetSQL": true,
	"TaskViewScopeSQL": true, "taskViewScopeCond": true, "dashboardScope": true, "inScopeAsset": true,
	"actionScope": true, "findingVisibilityWhere": true, "pairInScopeCond": true,
}

var pentestHelpers = map[string]bool{
	"pentestVisibilityCond": true, "pentestVisibilityExcl": true, "runFindingVisibleSQL": true,
	"FindingMemberVisibilitySQL": true, "FindingCountVisibilitySQL": true, "findingExcl": true,
	"memberFindingRule": true, "FindingVisibleSQL": true, "findingVisibilityWhere": true,
}

// findingReads lists the functions of this package whose SQL reads findings,
// with whether they apply the visibility rule (one call to a rule helper, or
// one scope and one pentest helper).
func findingReads(t *testing.T) map[string]bool {
	t.Helper()
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	parsed := make([]*ast.File, 0, len(files))
	consts := map[string]string{} // package-level string consts and vars
	values := map[string]ast.Expr{}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		src, err := os.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		f, err := parser.ParseFile(fset, name, src, 0)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, f)
		for _, d := range f.Decls {
			g, ok := d.(*ast.GenDecl)
			if !ok {
				continue
			}
			for _, sp := range g.Specs {
				vs, ok := sp.(*ast.ValueSpec)
				if !ok {
					continue
				}
				for i, n := range vs.Names {
					if i < len(vs.Values) {
						values[n.Name] = vs.Values[i]
					}
				}
			}
		}
	}
	for name, v := range values {
		consts[name] = sqlText(v, values, map[string]bool{name: true})
	}
	out := map[string]bool{}
	for _, f := range parsed {
		for _, d := range f.Decls {
			fd, ok := d.(*ast.FuncDecl)
			if !ok || fd.Body == nil {
				continue
			}
			var sql strings.Builder
			idents := map[string]bool{}
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.BasicLit:
					if x.Kind == token.STRING {
						s, _ := strconv.Unquote(x.Value)
						sql.WriteString(s + "\n")
					}
				case *ast.Ident:
					idents[x.Name] = true
					if s, ok := consts[x.Name]; ok {
						sql.WriteString(s + "\n")
					}
				}
				return true
			})
			if !readsFindings.MatchString(sql.String()) {
				continue
			}
			ok = false
			var scope, pentest bool
			for id := range idents {
				ok = ok || findingRuleHelpers[id]
				scope = scope || scopeHelpers[id]
				pentest = pentest || pentestHelpers[id]
			}
			out[funcKey(fd)] = ok || (scope && pentest)
		}
	}
	return out
}

// sqlText is the text of a package-level value, with that of the ones it is made
// of: a read behind two names is still a read.
func sqlText(e ast.Expr, values map[string]ast.Expr, seen map[string]bool) string {
	var b strings.Builder
	ast.Inspect(e, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.BasicLit:
			if x.Kind == token.STRING {
				s, _ := strconv.Unquote(x.Value)
				b.WriteString(s + "\n")
			}
		case *ast.Ident:
			if v, ok := values[x.Name]; ok && !seen[x.Name] {
				seen[x.Name] = true
				b.WriteString(sqlText(v, values, seen))
			}
		}
		return true
	})
	return b.String()
}

func funcKey(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return fd.Name.Name
	}
	t := fd.Recv.List[0].Type
	if s, ok := t.(*ast.StarExpr); ok {
		t = s.X
	}
	if id, ok := t.(*ast.Ident); ok {
		return id.Name + "." + fd.Name.Name
	}
	return fd.Name.Name
}

// Every repository function that reads findings applies the findings list's
// visibility rule (findingVisibleCond, or a data scope and a pentest helper),
// or is listed in findingReadsReviewed with the reason it need not. The list
// only shrinks: a new read must use the rule or be reviewed, and an entry
// that now applies the rule or no longer reads findings must be removed.
// FINDING_READS_PRINT=1 prints the unreviewed reads.
func TestFindingReads_UseTheVisibilityRule(t *testing.T) {
	reads := findingReads(t)
	if len(reads) < 50 {
		t.Fatalf("found only %d functions reading findings: the detector is broken", len(reads))
	}
	var missing, stale []string
	for fn, ok := range reads {
		_, listed := findingReadsReviewed[fn]
		switch {
		case !ok && !listed:
			missing = append(missing, fn)
		case ok && listed:
			stale = append(stale, fn+" (now applies the rule)")
		}
	}
	for fn := range findingReadsReviewed {
		if _, ok := reads[fn]; !ok {
			stale = append(stale, fn+" (no longer reads findings)")
		}
	}
	sort.Strings(missing)
	sort.Strings(stale)
	if os.Getenv("FINDING_READS_PRINT") != "" {
		for _, fn := range missing {
			t.Logf("\t%q: \"\",", fn)
		}
	}
	if len(missing) > 0 {
		t.Errorf("these functions read findings without the visibility rule (findingVisibleCond) and are not reviewed in findingReadsReviewed:\n  %s",
			strings.Join(missing, "\n  "))
	}
	if len(stale) > 0 {
		t.Errorf("remove these entries from findingReadsReviewed:\n  %s", strings.Join(stale, "\n  "))
	}
}

// The detector sees a read that skips the rule and one that applies it.
func TestFindingReads_DetectorSeesTheFixedReads(t *testing.T) {
	reads := findingReads(t)
	for _, fn := range []string{
		"IOCRepository.ListMatchesByIOC", "IOCRepository.ListMatchesByTenant",
		"FindingRepository.ListAffectedAssetsByVulnerabilityID", "AssetRiskQueueRepository.TopContributors",
		"VulnerabilityRepository.buildWhereClause", "AssetGroupRepository.GetGroupFindings",
		"FindingCorrelationRepository.Detections", "FindingRepository.AttackPathFindings",
		"FindingIssueLinkRepository.IssueGroup",
	} {
		if ok, found := reads[fn]; !found || !ok {
			t.Errorf("%s: found=%v applies the rule=%v, want both", fn, found, ok)
		}
	}
}

// findingReadsReviewed holds the reads of findings that do not call the
// visibility rule, each with the reason. Categories:
//   - "writer/system": ingest, merge, recompute, sweep or policy code with no
//     person reading the result;
//   - "by-id": the caller authorized the one finding first (scope and
//     campaign) and the read returns only that finding's own data;
//   - "rule": the read applies both rules by another mechanism the detector
//     does not see (a compiled findings registry, a service-side check);
//   - "follow-up": a person-facing read still to move onto the rule;
//   - "existing": a read that predates this list, classified by name and
//     caller in the 2026-12 sweep (writer, system, by-id, or a rule the
//     caller passes in), not re-read one by one.
//
// Entries are only removed, never added without review.
var findingReadsReviewed = map[string]string{
	"CampaignJobRepository.Link":                               "by id: links only findings that linkableJobFindings found under the visibility rule of the person, in the same transaction; no finding is returned",
	"FindingRepository.ListOpenIDsOnControlledAssets":          "system: ids for organization-wide counts only, given to a person who may write SLA settings",
	"ControlLoweringRepository.ClaimNotice":                    "system: only whether a leaked secret sits on a controlled asset, to queue it; nothing is shown",
	"FindingRepository.ScreenCandidates":                       "system: the daily job that holds open findings a refused answer supports; nothing is returned to anybody",
	"findingHeldCountSQL":                                      "counts under the WHERE of its callers, the finding list and its count, which carries the visibility rule of the person",
	"accessSees":                                               "counts per account: the assigned findings of that account without the assets hidden from it or from the reader of the review (HiddenAssetWhereExpr); one number, no finding",
	"aiChecks":                                                 "by id: what an AI concluded about findings the caller has read as the person (a page of the list, one finding, or the one a comment goes on)",
	"currentAIResult":                                          "writer: the standing conclusion of the finding a comment goes on, which the handler read as the person; decides whether the new one takes its place",
	"FindingRepository.SecretPlaces":                           "lines leaked secrets were reported on, used only to hide code; no finding reaches a reader",
	"FindingRepository.MoveReviewers":                          "writer: sets the reviewer of findings the service has read as the person (never a pentest finding), and returns the ids it moved out of those given",
	"lockAIChangeFindings":                                     "writer: the values before a change of the findings its caller names and the person may change, kept for the record; nothing is returned to anybody",
	"insertAIChanges":                                          "writer: stores the values before and after of the findings the write changed; nothing is returned to anybody",
	"markUndone":                                               "writer: locks the one finding of an undo, which the service has checked the person may work on; nothing is returned to anybody",
	"inheritReviewer":                                          "writer: a merge carries the reviewer of the finding that goes over to the one that stays; nothing is shown",
	"withMarked":                                               "system: whether a finding of the page has a marked duplicate, for a caller with all data only; decides the next statement and is shown to nobody",
	"pageSQL":                                                  "by id: the reviewer, source and status of a page the caller has just read, for the facts of that page",
	"FindingActivityRepository.ChangesSince":                   "ids and times only: its caller, my_work, reads each finding with the rights of the person (GetFindingsWithScope) and tells of no other",
	"AIAgentWorkRepository.Facts":                              "by id, for the reasons a finding is not given; the service leaves out the ids the person may not open (FilterFindings) before it says any reason, and OfFinding is asked after the handler checked the finding",
	"AIAgentWorkRepository.EndOverdue":                         "system: ends work on findings that were closed, deleted or taken out of scope; nothing is returned",
	"CIRunRepository.RetirePreview":                            "numbers for a person with ci:write before retiring a pipeline: how many findings it would close, and how many are kept open",
	"FindingRepository.PentestClientViews":                     "by id: times and comment counts of findings the caller has already opened, for those where the person is a campaign client",
	"pageFactsSQL":                                             "rule: the duplicates are counted under the compiled findings registry (data scope and MemberVisibility); the turn signals are read for ids of a page the caller has just read",
	"FindingRepository.KeptOpen":                               "by id: the service has checked the finding against the person's data scope (scopedFinding)",
	"FindingRepository.CountClosedDespiteKeptOpen":             "system: one number for the organization's upgrade check; nothing is shown",
	"FindingRepository.reopenKeptOccurrences":                  "system: writes the branch rows of kept findings during a run; nothing is shown",
	"confirmChosenSQL":                                         "confirm's locked read of the chosen proposals; ConfirmClosureProposals passes the data scope (proposalScope as cond)",
	"noteKeptOpenOutOfScope":                                   "writes only: the timeline of kept findings a scope change closed",
	"noteStatementHeldByKeepOpen":                              "writes only: the timeline of the finding a statement names",
	"SourceRetirementRepository.Preview":                       "numbers for a person who may retire the source: what the retirement would close",
	"AIAnswers.AnswerOf":                                       "the state of the answer of one finding: the service checks who may read it first (Enforcer.AssertAIAnswer), or tells only the people who asked",
	"AIChecks.KeepVerdict":                                     "writes only: keeps with a verdict the name of the asset it was asked about, which is never returned as it is (askedNames)",
	"aiQuestionsSQL":                                           "the text of the list of one's own questions: its caller Questions puts the rule (aiAnswerVisibleCond) into it",
	"AIChecks.Create":                                          "takes the ids its caller has already read under the person's data scope, and stores ids only",
	"aiCheckCandidates":                                        "system: orders the findings of a check; ids, severity and age, never shown",
	"nextAIQuestion":                                           "system: leaves out findings that were closed or hidden before their turn; writes only",
	"prepareAICheckAnew":                                       "system: prepares the check's own findings anew, and stores only whether they are closed or hidden; nothing is shown",
	"AIChecks.Decision":                                        "of a decision the caller confirmed with its token: which of the findings it claimed have moved; only their number is returned",
	"AIChecks.Claim":                                           "writes only: keeps for a decision the findings the person was shown under the rule (Group); nothing is returned",
	"AIChecks.GroupsWaiting":                                   "system: how many groups wait, for the worker's pace; never shown",
	"AIChecks.Judged":                                          "numbers of a trial for the person who judged each of its findings",
	"AIChecks.WeakParameter":                                   "system: names the parameter of the one finding whose question is being built; nothing is shown",
	"AIWorkQueue.AskAutomatic":                                 "system: reads one flag of the finding automatic triage is about to ask for: whether its asset is out of scope; nothing is shown",
	"AIWorkQueue.Marked":                                       "system: the queue worker takes findings that automatic triage could not queue yet; ids only, each goes into the queue of its own organization, and a person never sees the result",
	"notificationAssigneeExpr":                                 "the assignee of the finding a notice is about, with the pentest member rule; being the assignee stands in for the data scope, and both callers add the rule of hidden assets",
	"WorkMailRepository.LeaveOut":                              "system: which queued e-mails to drop; returns queue ids only, and who may open the item is asked at sending (workmail.Opener)",
	"WorkMailRepository.EnqueueDueSoon":                        "system: queues ids of findings near their deadline for their assignees; nothing is returned, and who may open the finding is asked at sending",
	"WorkMailRepository.EnqueueOverdueTx":                      "system: queues ids of overdue findings for their assignees; nothing is returned, and who may open the finding is asked at sending",
	"candidateSelect":                                          "system: the background ticket release job (and the status-change release it starts) re-checks a hold against its finding; tenant-scoped, no viewer, and the finding is never returned to a user",
	"AssetTechnologyRepository.OpenSoftwareFindings":           "per-asset read behind the asset's data scope check (handler); the pentest member rule comes from the viewer the caller passes in",
	"openAndGroups":                                            "per-asset path tree read behind the asset's data scope check; the pentest member rule comes from the viewer the caller passes in (openFinding member)",
	"ViaLabelRepository.ContributorsOf":                        "by-id: names the AI agents of findings the caller listed or opened under the rule; it returns no finding data and hides the names from a campaign's client",
	"clientRowSQL":                                             "rule: only takes agent labels away, from records the viewer reads as a campaign's client; the record itself was read under the rule",
	"clientTaskSQL":                                            "rule: only takes agent labels away, from tasks the viewer reads as a campaign's client; the task itself was read under the rule",
	"ThreatAlertResponseRepository.UnclaimedAlertFindings":     "system: threat alert response auto-join (ids only, tenant-scoped); a person never sees the result",
	"assumedDefaultSQL":                                        "system: whether a branch was ever reported on, to pick the default branch",
	"branchScanTraceSQL":                                       "system: whether a branch was ever scanned, so that a run can be compared with it",
	"FindingRepository.AutoFixBranchOccurrencesNotInRun":       "system: CI run coverage settles branch occurrences at ingest",
	"FindingRepository.AutoFixStaleBranchOccurrences":          "system: protected branch settlement at ingest",
	"FindingRepository.CheckTextsForPlatform":                  "system: records whether a handwritten text hides a value, for the search; stores a digest and yes or no, nothing is shown",
	"FindingRepository.checkTextsForPlatform":                  "system: records whether a handwritten text hides a value, for the search; stores a digest and yes or no, nothing is shown",
	"FindingRepository.noteTextCheck":                          "system: records whether a handwritten text hides a value, for the search; stores a digest and yes or no, nothing is shown",
	"FindingRepository.CIRunCoverageStaleFindings":             "system: CI run coverage at ingest",
	"FindingRepository.CountingBranchFixedFingerprints":        "system: protected branch fingerprint lookup at ingest",
	"countScopeFlagFindings":                                   "system: the scope effects pass counts the findings of the assets it hides or shows for the audit entry; tenant-scoped, no viewer",
	"scopeInUseSQL":                                            "system: the scope effects pass asks only whether a finding proves that a hidden asset is in use; tenant-scoped, no finding is returned or counted",
	"FindingRepository.MarkEdgeSourceGone":                     "system: edge sync marks the link's own source records stale, tenant-scoped; the findings are only matched, never returned",
	"WebEndpointRepository.FindingEndpointCandidates":          "system: refingerprint backfill command",
	"WebEndpointRepository.FindingEndpointTenants":             "system: refingerprint backfill command (tenant ids only)",
	"AssetIdentityBackfillRepository.GetStoredAssets":          "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"AssetIdentityBackfillRepository.ScanAssets":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"AssetLivenessRepository.CloseGone":                        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"AssetLivenessRepository.CountOpenFindings":                "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"AssetLivenessRepository.CountReopenable":                  "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"AssetLivenessRepository.ReopenNotGone":                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"AssetLivenessRepository.Rows":                             "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"AssetLivenessRepository.TenantsWithLiveness":              "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"AssetRepository.Delete":                                   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"AssetRepository.GetAggregateStats":                        "follow-up: open-finding counts of the asset stats without the pentest rule",
	"AssetRepository.ListAllNodes":                             "rule: the total and the part without pentest findings, cached per organization; the attack service shows the shared part plus PentestCountsByAsset (viewer.go)",
	"AssetRepository.PurgeDeleted":                             "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"AssetRepository.buildWhereClause":                         "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"AssetRepository.selectQuery":                              "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"AssetRiskQueueRepository.RefreshRollups":                  "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"AttachmentRepository.MarkOrphans":                         "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"AttachmentRepository.ListPurgeable":                       "system: the retention sweep asks only whether the finding of an attachment still exists; nothing of the finding is returned",
	"AttachmentRepository.DeletePurgeable":                     "system: the retention sweep asks once more whether the finding of an attachment still exists; writes only",
	"BusinessUnitRepository.RecalculateCounts":                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"CIRunRepository.FindingFixAdvice":                         "system: fix text of the findings of one run's own verdict, by id and organization, written into that run's result, which already names them",
	"CIRunRepository.FindingsByFingerprints":                   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"CIRunRepository.RejudgeCommits":                           "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"CIRunRepository.RunFindings":                              "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"CIRunRepository.SetGateBaseline":                          "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"cycleScope.finding":                                       "narrowing predicate inside CTEMCycleMetricsRepository.Compute: it only limits that count to the cycle's assets",
	"CTEMCycleMetricsRepository.Compute":                       "follow-up: organization cycle counts computed lazily and stored, read by any ctem_cycles:read holder",
	"CTEMCycleMetricsRepository.computeOpenAtClose":            "part of Compute: the open P0 and P1 counts of the same stored cycle figures",
	"ClearLegacySecretFingerprints":                            "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ComplianceCheckRepository.ListControlAssets":              "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ComplianceCheckRepository.ListControls":                   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"listSBOMEntries":                                          "rule: packageVulnCond (findingViewerCond), and the caller's asset scope",
	"listVersions":                                             "rule: packageVulnCond (findingViewerCond), and the caller's asset scope",
	"countNotInUse":                                            "rule: packageVulnCond (findingViewerCond), and the caller's asset scope",
	"openFixesByVersion":                                       "rule: packageVulnCond (findingViewerCond), and the caller's asset scope on the package links",
	"DashboardRepository.GetFindingStats":                      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"DashboardRepository.GetRepositoryStats":                   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"DashboardRepository.mttdInternetFacing":                   "rule: pentest rule in SQL; organization-wide view refused to a restricted viewer by the handler",
	"DashboardRepository.mttrValidated":                        "rule: pentest rule in SQL; organization-wide view refused to a restricted viewer by the handler",
	"DashboardRepository.mttv":                                 "rule: pentest rule in SQL; organization-wide view refused to a restricted viewer by the handler",
	"DashboardRepository.ownerAcceptance":                      "rule: pentest rule in SQL; organization-wide view refused to a restricted viewer by the handler",
	"daySnapshotSQL":                                           "system: the daily job stores counts of the whole organization, with the predicates of the live widgets (findingWhere); no viewer, nothing is returned to a user",
	"DashboardWidgetRepository.AcceptanceExpiry":               "follow-up: campaign membership rule only; the client role's unpublished-finding exclusion is missing",
	"DashboardWidgetRepository.ClosedByTool":                   "follow-up: campaign membership rule only; the client role's unpublished-finding exclusion is missing",
	"DashboardWidgetRepository.ClosureQuality":                 "follow-up: campaign membership rule only; the client role's unpublished-finding exclusion is missing",
	"DashboardWidgetRepository.HasFindings":                    "follow-up: campaign membership rule only; the client role's unpublished-finding exclusion is missing",
	"DashboardWidgetRepository.Outcomes":                       "follow-up: campaign membership rule only; the client role's unpublished-finding exclusion is missing",
	"DashboardWidgetRepository.Rank":                           "follow-up: campaign membership rule only; the client role's unpublished-finding exclusion is missing",
	"scopeEffectsPossibleSQL":                                  "system: whether an organization has anything for the scope pass to do; one yes or no, no finding reaches a person",
	"ticketIssues":                                             "dashboard finding rule (findingWhere: campaign membership rule only), like the other dashboard reads; the client role's unpublished-finding exclusion is missing",
	"DashboardWidgetRepository.TicketNoise":                    "follow-up: campaign membership rule only; the client role's unpublished-finding exclusion is missing",
	"DashboardWidgetRepository.TicketsByTeam":                  "follow-up: campaign membership rule only; the client role's unpublished-finding exclusion is missing",
	"DashboardWidgetRepository.TopFix":                         "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"DashboardWidgetRepository.Validation":                     "follow-up: campaign membership rule only; the client role's unpublished-finding exclusion is missing",
	"DataFlowRepository.GetDataFlowsForFindings":               "by-id read inside the organization: every caller passes findings it has already read with the reader's rights",
	"DataFlowRepository.changedTaintSources":                   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"DataFlowRepository.moveTraces":                            "write at intake: bound to the organization, on rows the same report just matched, returns nothing",
	"DataFlowRepository.replaceOne":                            "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"DataFlowRepository.storedTraceHashes":                     "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"DataScopeRepository.FindingAssetID":                       "system: data scope enforcer back end",
	"DataScopeRepository.FindingIDsInScope":                    "system: data scope enforcer back end",
	"DataScopeRepository.FindingIDsOwnedViaTask":               "system: data scope enforcer back end",
	"DataScopeRepository.FindingIDsVisible":                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"DataScopeRepository.FindingPentestAccess":                 "system: data scope enforcer back end",
	"FindingRepository.NewestIDs":                              "rule: the filter carries both rules (the caller's data scope and campaign membership, buildWhereClause); TestRuleTestReads_DB",
	"FindingRepository.RuleFacts":                              "by id: the ids NewestIDs gave the same caller in the same call, tenant-scoped",
	"FindingRepository.listByAssetAfter":                       "system: the finding-priority worker reads one asset of the queue, tenant-scoped; no person reads the result",
	"FindingRepository.NoteSeenInOlderCommit":                  "system: a CI report notes in the timeline that a finding stays closed",
	"FindingRepository.PentestFindingPublishedToClient":        "system: by-id client publication check behind the campaign gate",
	"FindingRepository.PentestFindingsNotPublishedToClient":    "system: report delivery check (counts, no rows) behind the campaign lead gate",
	"ExplorationControllerRepository.MatchState":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ExplorationControllerRepository.RunFindings":              "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ExplorationControllerRepository.Subjects":                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ExplorationRepository.GetLead":                            "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ExplorationRepository.ListLeads":                          "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ExplorationRepository.ScopedSummary":                      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ExplorationTriggerRepository.GoneWithOpenFindings":        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ExplorationTriggerRepository.UnconfirmedCriticalMatches":  "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingAcceptanceExpiryRepository.ExpireStaleRequests":    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingAcceptanceExpiryRepository.ListDue":                "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingAcceptanceExpiryRepository.endAcceptance":          "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingApprovalRepository.ApprovalFindingFacts":           "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingApprovalRepository.BatchMembers":                   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingApprovalRepository.FalsePositiveFacts":             "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingApprovalRepository.ListBatches":                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingApprovalRepository.PolicyFacts":                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingApprovalRepository.PolicyFactsMany":                "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingApprovalRepository.decidedAloneNeedingSecond":      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingCommentRepository.GetByTenantAndID":                "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingCorrelationRepository.UpsertInjectionPoints":       "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingCorrelationRepository.link":                        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingCorrelationRepository.planAsset":                   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingCorrelationRepository.release":                     "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingCorrelationRepository.storedPoints":                "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingCorrelationRepository.upsertPointsByID":            "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingDecisionKeepRepository.KeepDecision":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingDefinitionRepository.ReplaceForFinding":            "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingEvidenceRepository.FindingExists":                  "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingEvidenceRepository.FindingSource":                  "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingEvidenceRepository.InsertForFinding":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingEvidenceRepository.InsertManual":                   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingEvidenceRepository.forAIFacts":                     "by-id read of what is recorded for findings the caller loaded; the AI services check the person's access to each one first",
	"FindingEvidenceRepository.State":                          "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingIssueLinkRepository.LinkAliasCollisions":           "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingIssueLinkRepository.DeriveByFingerprints":          "writer: links the findings of an ingest batch with each other; only counts are returned",
	"FindingIssueLinkRepository.DeriveByIDs":                   "system: the link backfill command; only counts are returned",
	"FindingIssueLinkRepository.planTenant":                    "system: the link backfill command counts what it would link; only counts are returned",
	"FindingIssueLinkRepository.ListLinkableIDs":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingIssueLinkRepository.ReportedByOpenGroup":           "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingIssueLinkRepository.TenantsWithLinkableFindings":   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingIssueLinkRepository.Unlink":                        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingIssueLinkRepository.aliasCandidates":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingIssueLinkRepository.rekeyAlias":                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingMaterialChangeRepository.FlagDecision":             "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingMaterialChangeRepository.ListStandingDecisions":    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingMaterialChangeRepository.revokeFalsePositive":      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRekeyRepository.Holders":                           "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRekeyRepository.ListAtVersion":                     "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRekeyRepository.ListCandidates":                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRekeyRepository.Rekey":                             "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRekeyRepository.Restore":                           "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRekeyRepository.TenantsAtVersion":                  "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRekeyRepository.TenantsBelowVersion":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRekeyRepository.TenantsToRekey":                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRekeyRepository.listDASTRows":                      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRekeyRepository.repairDASTGroup":                   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRemediationKeyRepository.CountByKeyInScope":        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRemediationKeyRepository.FindingIDsAfter":          "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRemediationKeyRepository.GroupOwners":              "reads under the person's data scope (dataScopeCond), pentest findings left out by source; counts and ids per asset owner",
	"FindingRemediationKeyRepository.KeySources":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRemediationKeyRepository.KeySourcesByFingerprints": "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRemediationKeyRepository.ListGroups":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRemediationKeyRepository.ListGroupsWork":           "the counts of ListGroups with the state of the work: under the person's data scope, pentest findings left out by source",
	"FindingRemediationKeyRepository.OpenFindingIDs":           "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRemediationKeyRepository.SiblingKeySources":        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRemediationKeyRepository.TenantsWithFindings":      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.AdoptClientKeyedFingerprint":            "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.AdoptLegacyFingerprint":                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.ApplyVEXNotAffected":                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"autoReopenSQL":                                            "system: a report reopens findings at ingest",
	"FindingRepository.BatchCountByAssetIDs":                   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.BranchOnlyIDs":                          "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.CancelStaleClosureProposals":            "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.CheckFingerprintsExist":                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.ClearScannerOutputClosedBefore":         "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.CompliancePassCandidates":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.Count":                                  "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.CountAutoResolveCandidates":             "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.CountByAssetID":                         "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.CountBySeverityForScan":                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.CountByTechnique":                       "rule: the filter of the pentest findings list, campaign membership and published-only in SQL (campaignaccess.FindingVisibleSQL); TestPentestFindingListFilter_DB compares it with the list per viewer",
	"FindingRepository.CountClosureProposals":                  "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.countFacets":                            "rule: compiled findings registry (data scope and MemberVisibility)",
	"FindingRepository.CountOpenByAssetID":                     "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.CountOutOfScopeReasons":                 "rule: compiled findings registry (data scope and MemberVisibility); the service compiles the list's own filter for the caller",
	"FindingRepository.CountWhere":                             "rule: compiled findings registry (data scope and MemberVisibility)",
	"FindingRepository.CountWindow":                            "follow-up: scheduled report count, scope applied, pentest rule not",
	"FindingRepository.CoverageCandidateAssets":                "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.CoverageUntouched":                      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.StoredEvidence":                         "system: ingest matches a report's keys, nothing is returned to a caller",
	"FindingRepository.LinkSeparateFindings":                   "writer: ingest names a new and a stored finding on each other's timeline; both are on one asset",
	"FindingRepository.DefaultBranchResolvedFingerprints":      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.Delete":                                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.DeleteByAssetID":                        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.DeleteByScanID":                         "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.ExistsByFingerprint":                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.ExistsByIDs":                            "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.ExplainIdentity":                        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.FileCoverageCandidates":                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.FindingRiskTiers":                       "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.FingerprintsOpenOnBranch":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.GetInterop":                             "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.GetSLABreakdownWhere":                   "rule: compiled findings registry (data scope and MemberVisibility)",
	"FindingRepository.GetScannerEvidence":                     "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.GetStats":                               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.GetStatsWhere":                          "rule: compiled findings registry (data scope and MemberVisibility)",
	"FindingRepository.HumanResolvedFingerprints":              "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.FindingsSeenLater":                      "system: a report that ran again later asks at ingest which of its own findings a newer scan saw; tenant-scoped, returns fingerprints to the ingest, nothing to a person",
	"FindingRepository.IDsWhere":                               "rule: compiled findings registry (data scope and MemberVisibility)",
	"FindingRepository.idleToolFindings":                       "system: which findings go on Ready to close; the proposals are listed under the data scope of the person who opens the page",
	"otherToolsSeeing":                                         "system: the retest settle asks which other tools see its one finding, by id inside its transaction; tool names only",
	"FindingRepository.KeepWhatOtherToolsSee":                  "system: a closing run asks which of its candidates another tool still sees; ids of the tenant only, and a person never sees the result",
	"FindingRepository.ImportCoverageCandidates":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.ImportCoverageUntouched":                "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.IsHeld":                                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.KEVCriticalCountsByAsset":               "rule: the total and the part without pentest findings, cached per organization; the attack service shows the shared part plus PentestCountsByAsset (viewer.go)",
	"FindingRepository.List":                                   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.ListClosureProposals":                   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.ListComponentCVEPairs":                  "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.ListIDsByWorkItemURI":                   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.ListOpenFindingAssetIDs":                "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.ListPackageFixSiblings":                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.ListRecentlyAutoClosed":                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.ListSourceRecords":                      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.ListThreatFindings":                     "rule: pentest findings left out in SQL; the threat model built from it is stored for everybody",
	"FindingRepository.MarkDuplicateTargetsSeen":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.NoteAssumedPath":                        "system: writes the 'path taken as direct' timeline note at ingest; tenant-scoped, no viewer, no finding is returned to a person",
	"FindingRepository.NoteNotRechecked":                       "system: writes the 'not rechecked' timeline note at ingest; tenant-scoped, no viewer, no finding is returned to a person",
	"FindingRepository.NoteSeenBehindBlockPage":                "system: writes the 'seen behind a block page' timeline note at ingest; tenant-scoped, no viewer, no finding is returned to a person",
	"FindingRepository.hostScopes":                             "system: closing at ingest asks where the host of each candidate is (internal, public or not known); tenant-scoped, returns that per finding id to the ingest, nothing to a person",
	"FindingRepository.MatchVEXDocument":                       "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.MergeStaleKey":                          "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.PromoteBranchOnlyByFingerprints":        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.RecordClosureProposals":                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.ReopenAutoClosedNotFixed":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.ResolveRepoCoverageStale":               "system: a scan closes the findings it proved fixed; the read names their repositories",
	"FindingRepository.ResolveSourceMitigated":                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.RuleProvenance":                         "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.SetPentestDuplicate":                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.SourceBreakdown":                        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.StoreWebLocations":                      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.StoredFindingStates":                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.TemplateBaseline":                       "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.TemplateDriftedFindings":                "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.TemplateSightingSensors":                "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.UpsertBranchOccurrences":                "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.adopt":                                  "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.coverageStale":                          "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.decideSkipped":                          "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.groupByAsset":                           "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.groupByCVE":                             "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.groupByComponent":                       "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.groupByField":                           "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.groupByOwner":                           "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.groupByRule":                            "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.identitySources":                        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.mergedDuplicates":                       "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.newFingerprints":                        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.repoCoverageStale":                      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.resolveFingerprintAliasChunk":           "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.selectQuery":                            "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRepository.selectQueryForEnrichment":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRetestRepository.Hold":                             "writer: marks findings the caller has already read as waiting for their check; returns nothing",
	"FindingRetestRepository.ListAutoCandidates":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingRetestRepository.NetworkPath":                      "system: a retest compares the network path of its jobs with that of the last sighting; tenant-scoped, returns same, different or unknown, nothing to a person",
	"FindingRetestRepository.Settle":                           "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingSLARestartRepository.LoadRegressionCandidates":     "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"FindingSLARestartRepository.SLAClock":                     "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"InfoReclassifyRepository.CountReclassified":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"InfoReclassifyRepository.InfoFindings":                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"InfoReclassifyRepository.TenantsWithInfoFindings":         "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"IngestReceiptRepository.ActionCountsBySeverity":           "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"IngestReceiptRepository.FindingSightings":                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"IngestReceiptRepository.ListActions":                      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"KEVEscalator.countUnmarked":                               "system: how many findings the known-exploited job left unmarked, one number over the organizations that failed, for the operator's log; no person reads it in the product",
	"KEVEscalator.pending":                                     "writer/system: the ids the known-exploited job marks next, tenant by tenant; no person reads the result",
	"LicensePolicyRepository.LicenseFindings":                  "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"LifecycleSubStatusRepository.CountFindings":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"LimitsRepository.Usage":                                   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"LocationMergeRepository.LocationMergeTenants":             "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"LocationMergeRepository.applyGroup":                       "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"LocationMergeRepository.listCandidates":                   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"MaskSecretResetTenants":                                   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"NotificationFactsRepository.Finding":                      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"NotificationGroupRepository.items":                        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"PentestCampaignRepository.GetStats":                       "rule: campaign membership checked by the service before the read",
	"PentestCampaignRepository.GetStatsByIDs":                  "rule: campaign membership checked by the service before the read",
	"PentestCampaignRepository.GetWorkCountsByIDs":             "rule: campaign membership checked by the service before the read",
	"PentestRetestRepository.ListByCampaign":                   "rule: campaign membership checked by the service before the read",
	"ProgramDeliveryRepository.Resolve":                        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RemediationOwnerAccessRepository.OpenFindingRefs":         "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RemediationOwnerAccessRepository.TaskOpenPrimaryRefs":     "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RemediationSuggestionRepository.acceptSuggestionOnce":     "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RemediationSuggestionRepository.Candidates":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RemediationSuggestionRepository.OwnsFindingAssets":        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RemediationSuggestionRepository.SuggestionMembers":        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RemediationTaskRepository.ActiveTaskIDsOfAsset":           "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RemediationTaskRepository.ClaimQueryFindings":             "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RemediationTaskRepository.FindingStatuses":                "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RemediationTaskRepository.NewPrimaryIDs":                  "write: the caller first requires the whole task to be visible to the person (writableTask); pentest findings are left out; the ids only feed the status change",
	"RemediationTaskRepository.OpenPrimaryIDs":                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RemediationTaskRepository.PentestFindingIDs":              "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RemediationTaskRepository.PrimaryHolders":                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RemediationTaskRepository.QueryPreviewStats":              "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RemediationTaskRepository.StaleTasksForPlatform":          "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RemediationTaskRepository.moveInTx":                       "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RemediationTaskRepository.notMembersInTx":                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RemediationTaskRepository.regressInTx":                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RepositoryExtensionRepository.selectQuery":                "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"RepositoryMergeRepository.countMoved":                     "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ResetMaskSecretFingerprints":                              "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"SLAPolicyRepository.PreviewDefault":                       "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ScopeCoverageRepository.countMatches":                     "follow-up: open and critical counts of a scope exclusion preview without the pentest rule",
	"ScopeEffectsRepository.CloseOutOfScope":                   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ScopeEffectsRepository.ReopenBackInScope":                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ScoringRepository.AnyRanked":                              "system: the finding-priority worker asks only whether an asset has open findings ranked with a given range of versions; no person reads the result",
	"ScoringRepository.Claim":                                  "system: the priority worker takes assets off its queue and asks only whether one still has findings from before the new model; no person reads the result",
	"ScoringRepository.ClaimDrainedSummaries":                  "system: asks only whether findings are still waiting for the new model before the organization's one summary goes out; the summary has the organization's totals, no finding",
	"ScoringRepository.RecordImpact":                           "writes only: keeps the ids of the findings the worker has just made P0; the findings list shows them under its own rule",
	"ScoringRepository.EnqueueIntelChanges":                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ScoringRepository.EnqueueReconcile":                       "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ScoringRepository.EnqueueTenant":                          "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ScoringRepository.enqueueFeedExploitationChanges":         "writer/system: the intel sweep queues assets for the finding-priority worker, tenant by tenant; no person reads the result",
	"ScoringRepository.RefreshFindingEPSS":                     "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"SensorReachRepository.FingerprintAssetIDs":                "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"SoftwareMatchRepository.ExistingFingerprints":             "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"SoftwareMatchRepository.FindingLink":                      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"SoftwareMatchRepository.MatcherFindings":                  "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"SoftwareMatchRepository.OpenCVEsOnAssets":                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"SoftwareMatchRepository.RekeyMatcherFinding":              "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"SupportReadRepository.GetAsset":                           "system: platform support access, not a tenant member",
	"SupportReadRepository.ListAssets":                         "system: platform support access, not a tenant member",
	"SupportReadRepository.ListFindings":                       "system: platform support access, not a tenant member",
	"SupportReadRepository.Overview":                           "system: platform support access, not a tenant member",
	"SuppressionRepository.RulePolicyInputs":                   "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"SuppressionRepository.findingFacts":                       "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"SuppressionRepository.loadSample":                         "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ThreatAlertRepository.ActiveWindowVulns":                  "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ThreatAlertRepository.CoveredByAlert":                     "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ThreatAlertRepository.Get":                                "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ThreatAlertRepository.HostCloseReasons":                   "system: the background planner counts why an alert's held hosts closed (tenant-scoped, counts only, no viewer and no finding is returned to a user)",
	"ThreatAlertRepository.TenantsAffectedBy":                  "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"ThreatAlertRepository.affectedAssets":                     "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"TicketCreatePolicyRepository.Preview":                     "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"VAEvidenceRepository.FindingFactsFor":                     "system: ingest of a Tenable.sc sync loads the open findings it may close, by id, tenant-scoped; no viewer, nothing is returned to a user",
	"VAEvidenceRepository.OpenFindingsForHosts":                "system: ingest of a Tenable.sc sync finds the open findings of the scanned hosts to close on per-host evidence; tenant-scoped ids only, no viewer",
	"VAEvidenceRepository.PendingMitigated":                    "system: ingest of a Tenable.sc sync re-evaluates the findings its command named as mitigated; tenant-scoped ids only, no viewer",
	"VEXStatementRepository.CandidateFindings":                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"VEXStatementRepository.FindingsByFingerprints":            "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"VEXStatementRepository.FindingsWithStatement":             "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"VEXStatementRepository.UnbackedRequests":                  "system: the daily job, across tenants; returns ids only, each settled in its own tenant",
	"governingStatements":                                      "system: the statement that stands behind a waiting VEX request, by finding id in the transaction that closes it; shows none to a person",
	"WorkItemSubscriptionRepository.AssetOwners":               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"accessReport":                                             "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"activePrimaryRowsInTx":                                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"appendCheckHistory":                                       "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"applySuppressionChunk":                                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"approvalListWhere":                                        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"approvalQueueCond":                                        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"approvalWhere":                                            "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"branchPresenceCTE":                                        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"cappedFacetsSQL":                                          "rule: compiled findings registry (data scope and MemberVisibility)",
	"findingCountSQL":                                          "rule: compiled findings registry (data scope and MemberVisibility)",
	"findingWindowWhere":                                       "rule: only narrows: the compiled filter (data scope and MemberVisibility) is applied in full; the read without the data scope, same tenant, only picks which ids to try first",
	"buildFindingPageQuery":                                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"closedFindingsInTx":                                       "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"findingIsPentestTx":                                       "by-id read of one column (source) of the finding an approval already names, tenant-scoped, inside the decision transaction, to pick the write statement; nothing is returned to the caller",
	"confirmVersionMatches":                                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"countAlreadyOnReceipt":                                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"cveListStatement":                                         "rule: compiled findings registry (data scope and MemberVisibility)",
	"ensureMergeLocation":                                      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"evidenceTargets":                                          "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"findingPracticeConflictSQL":                               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"findingStatusDigest":                                      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"findingsByFingerprint":                                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"keepOwnFirstDay":                                          "writer: the merge of two findings, both ids given by the merge; returns nothing",
	"tellHold":                                                 "by-id read inside the merge, for the note of the survivor; returns no finding",
	"foldLoser":                                                "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"graphNodeSelect":                                          "rule: packageVulnCond (findingViewerCond); the caller of the read checks the asset",
	"insertDecided":                                            "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"insertFindingTaskActivityInTx":                            "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"insertLocation":                                           "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"insertMembersInTx":                                        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"insertReceiptActions":                                     "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"insertVEXFalsePositiveRequests":                           "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"keyHolder":                                                "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"knownExploited":                                           "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"listMergedFindings":                                       "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"loadHolders":                                              "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"loadNamesAndLinks":                                        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"loadSuppressedCandidates":                                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"lockAndDecideSuppression":                                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"lockDuplicateCandidates":                                  "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"lockKeyHolder":                                            "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"lockLegacyRequestResponses":                               "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"makeIssueLink":                                            "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"memberCountsSQL":                                          "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"mergeFindingInto":                                         "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"notificationAssetExpr":                                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"packagesCTE":                                              "rule: openPackageFindingCond (findingViewerCond), and the caller's asset scope on the package links",
	"pickArchiveBatch":                                         "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"raiseDecisionReview":                                      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"refuseDecidedFalsePositive":                               "reads only the status of the finding a decision names, inside its write, after the caller's access was checked",
	"recheckSinglePerson":                                      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"reclassifiedToRestore":                                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"recordEPSSHistory":                                        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"recordLivenessHistory":                                    "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"recordSightings":                                          "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"refreshRepositoryComponentCounts":                         "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"rekeyMergedFinding":                                       "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"rememberFindingKey":                                       "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"revertOne":                                                "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"scopedFindingsCTE":                                        "rule: compiled findings registry (data scope and MemberVisibility)",
	"sourceClassifySQL":                                        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"sourceRecordsUpsert":                                      "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"suppressionCandidatePage":                                 "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"taskListWhere":                                            "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"taskVisibleCond":                                          "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"taskMemberInScopeSQL":                                     "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"unavailableFindingsInTx":                                  "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"upsertCheckStates":                                        "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"usageSelect":                                              "rule: packageVulnCond (findingViewerCond); the caller of the read checks the asset",
	"visibleLateral":                                           "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"liveSignalsSQL":                                           "helper: aggregates per task what the condition of its caller lets through; urgencyQuery passes the scope and visibility of the reader",
	"overdueCond":                                              "helper: its caller passes the scope and visibility of the reader, applied to every member finding it reads",
	"seenMembersSQL":                                           "helper: the member rows the reader may see, through memberFindingCond (the reader's scope) and the pentest condition its caller passes in",
	"urgencyQuery":                                             "reads findings only for members in seenMembersSQL when the reader is limited; the rest of its figures filter on that set",
	"lockFindingRows":                                          "existing: writer, system, by-id read, or a rule the caller passes in (2026-12 sweep by name; not re-read one by one)",
	"lockMergedFindings":                                       "locks the findings an asset merge is about to write, inside the merge transaction; returns nothing",
	"earlierToolRecordSQL":                                     "system: an ingest records the tool that saw its own findings before, by id of the tenant; writes a record, returns nothing",
}
