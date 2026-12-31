package unit

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Two guards for background work.
//
// 1. context.Background() and context.TODO() outside program entry points and
//    tests. Work started from a request or a worker gets that caller's context:
//    context.WithTimeout(context.WithoutCancel(ctx), d) when it must outlive
//    the caller (it keeps the request id and logger fields, loses only the
//    cancellation). A fresh context stays right where the caller's values must
//    not reach the work (a view part authenticates on its own, system work a
//    member's request starts must not take that member's visibility) and at
//    the root of a worker loop. The files that have them today are listed with
//    their count. Lower an entry when you remove one. New code passes the
//    caller's context; it gets an entry only where the caller's values must
//    not reach the work, with the reason beside it.
//
// 2. A repository read a worker drains (a method named for due, expired,
//    stale, stuck, overdue or orphan rows) is bounded with LIMIT, batched with
//    an ordered cursor or FOR UPDATE SKIP LOCKED, so one tick never loads the
//    whole backlog.

func workerGuardRoot() string { return filepath.Join("..", "..") }

// backgroundContextDebt is the number of context.Background()/TODO() calls
// each file has. It shrinks; the only new entries are those with a reason
// beside them (see above).
var backgroundContextDebt = map[string]int{
	"internal/app/asset/change_timeline.go":                      1,
	"internal/app/asset/group.go":                                2,
	"internal/app/asset/group_rule_members.go":                   1,
	"internal/app/asset/group_rule_scheduler.go":                 1,
	"internal/app/asset/service.go":                              2,
	"internal/app/assetdiscovery/notifier.go":                    1,
	"internal/app/auth/oauth.go":                                 1,
	"internal/app/automation/event_dispatcher.go":                4,
	"internal/app/automation/event_dispatcher_discovery.go":      2,
	"internal/app/automation/executor.go":                        3,
	"internal/app/command/expiration_checker.go":                 2,
	"internal/app/coverage/path_discovery.go":                    1,
	"internal/app/easm/join_scheduler.go":                        1,
	"internal/app/easm/network_seeds.go":                         2,
	"internal/app/easm/sweep.go":                                 1,
	"internal/app/feedsync/runner.go":                            1,
	"internal/app/finding/lifecycle_scheduler.go":                1,
	"internal/app/ingest/background.go":                          1,
	"internal/app/ingest/quarantine.go":                          1,
	"internal/app/ingest/service.go":                             1,
	"internal/app/integration/service.go":                        1,
	"internal/app/module/service.go":                             1,
	"internal/app/outbox/scheduler.go":                           3,
	"internal/app/platformemail/service.go":                      1,
	"internal/app/refusedsignin/service.go":                      1,
	"internal/app/scan/scheduler.go":                             2,
	"internal/app/scope/effects.go":                              2,
	"internal/app/scopenames/service.go":                         1,
	"internal/app/security_validator.go":                         1,
	"internal/app/sensor/liveness.go":                            3,
	"internal/app/sensor/service.go":                             2,
	"internal/app/template/validator.go":                         1,
	"internal/app/vulnfeedsources/service.go":                    1,
	"internal/app/vulnmatch/service.go":                          1,
	"internal/infra/controller/controller.go":                    2,
	"internal/infra/http/handler/scan_run_log_handler.go":        1,
	"internal/infra/http/handler/scope_handler.go":               3,
	"internal/infra/http/handler/view_parts.go":                  1,
	"internal/infra/http/middleware/mcp_principal.go":            1, // WithoutCancel(session) would carry the person's rights into the application's call
	"internal/infra/jobs/ai_triage_recovery.go":                  1,
	"internal/infra/llm/factory.go":                              3,
	"internal/infra/opsmetrics/collector.go":                     1,
	"internal/infra/postgres/connection.go":                      1,
	"internal/infra/postgres/controller_lease_repository.go":     2,
	"internal/infra/postgres/jira_change_repository.go":          1,
	"internal/infra/postgres/ticket_create_policy_repository.go": 1,
	"internal/infra/redis/client.go":                             1,
	"internal/infra/scm/gitlab.go":                               1,
	"internal/infra/sensortransport/mtls.go":                     1,
	"internal/infra/signer/client.go":                            1,
	"internal/infra/websocket/hub.go":                            5,
	"internal/migrate/runner.go":                                 1,
	"internal/server/access_request_mailer.go":                   1,
	"internal/server/admin_breakglass_idp.go":                    2,
	"internal/server/admin_factor_mailer.go":                     1,
	"internal/server/admin_roster_notice.go":                     1,
	"internal/server/console_settings.go":                        1,
	"internal/server/content_catalog.go":                         1,
	"internal/server/diag_cmd.go":                                1,
	"internal/server/feeds.go":                                   1,
	"internal/server/healthcheck.go":                             1,
	"internal/server/idle_workspace_mailer.go":                   1,
	"internal/server/internal_api.go":                            1,
	"internal/server/main.go":                                    3,
	"internal/server/scope_approvers_wiring.go":                  4,
	"internal/server/services.go":                                10,
	"internal/server/signup_policy_mailer.go":                    1,
	"internal/server/workers.go":                                 4,
	"pkg/httpsec/egress_transport.go":                            1,
	"pkg/httpsec/ssrf.go":                                        1,
}

// backgroundContextExempt reports whether a file may create root contexts
// freely: tests, test helpers, commands and one-off tools.
func backgroundContextExempt(rel string, f *ast.File) bool {
	switch {
	case strings.HasSuffix(rel, "_test.go"),
		strings.HasPrefix(rel, "tests/"),
		strings.HasPrefix(rel, "cmd/"),
		strings.HasPrefix(rel, "internal/tools/"),
		strings.Contains(rel, "/testutil/"),
		strings.Contains(rel, "/testdb/"),
		strings.HasPrefix(rel, "pkg/extension/extensiontest/"):
		return true
	}
	// Package main is an entry point; a package named ...test is a test helper.
	return f.Name.Name == "main" || strings.HasSuffix(f.Name.Name, "test")
}

// isRootContextCall reports whether n is context.Background() or context.TODO().
func isRootContextCall(n ast.Node) bool {
	call, ok := n.(*ast.CallExpr)
	if !ok || len(call.Args) != 0 {
		return false
	}
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || (sel.Sel.Name != "Background" && sel.Sel.Name != "TODO") {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == "context"
}

// walkWorkerGuardGo parses every .go file under the server module, outside vendor
// and node_modules, and hands it to fn with its slash path.
func walkWorkerGuardGo(t *testing.T, fn func(rel string, f *ast.File, fset *token.FileSet)) {
	t.Helper()
	root := workerGuardRoot()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case "vendor", "node_modules", "testdata", ".git":
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(path, ".go") {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		fn(filepath.ToSlash(rel), f, fset)
		return nil
	})
	if err != nil {
		t.Fatalf("walk: %v", err)
	}
}

func TestBackgroundContextOnlyShrinks(t *testing.T) {
	counts := map[string]int{}
	walkWorkerGuardGo(t, func(rel string, f *ast.File, _ *token.FileSet) {
		if backgroundContextExempt(rel, f) {
			return
		}
		ast.Inspect(f, func(n ast.Node) bool {
			if isRootContextCall(n) {
				counts[rel]++
			}
			return true
		})
	})

	var problems []string
	for rel, n := range counts {
		allowed := backgroundContextDebt[rel]
		switch {
		case n > allowed:
			problems = append(problems, rel+": new context.Background()/TODO(); pass the caller's context "+
				"(context.WithoutCancel(ctx) plus a timeout for detached work)")
		case n < allowed:
			problems = append(problems, rel+": fewer root contexts than listed; lower its entry in backgroundContextDebt")
		}
	}
	for rel := range backgroundContextDebt {
		if counts[rel] == 0 {
			problems = append(problems, rel+": no root context left; remove its entry from backgroundContextDebt")
		}
	}
	sort.Strings(problems)
	for _, p := range problems {
		t.Error(p)
	}
}

// workerReadName matches repository methods a background worker drains.
var workerReadName = regexp.MustCompile(`(?i)^(list|find|get|claim|select)\w*(due|expired|expiry|stale|stuck|overdue|orphan)`)

// unboundedWorkerReadOK lists worker-named reads that may stay without LIMIT,
// each with the reason.
var unboundedWorkerReadOK = map[string]string{
	// One row per intelligence feed (a fixed, small set), not per tenant.
	"internal/infra/postgres/threatintel_repository.go:GetDueForSync": "one row per feed source",
	// Count queries return one row.
	"internal/infra/postgres/compliance_assessment_repository.go:GetOverdueCount": "count, one row",
}

func TestWorkerReadsAreBounded(t *testing.T) {
	var problems []string
	walkWorkerGuardGo(t, func(rel string, f *ast.File, fset *token.FileSet) {
		if !strings.HasPrefix(rel, "internal/infra/postgres/") || strings.HasSuffix(rel, "_test.go") {
			return
		}
		for _, decl := range f.Decls {
			fd, ok := decl.(*ast.FuncDecl)
			if !ok || fd.Recv == nil || fd.Body == nil || !workerReadName.MatchString(fd.Name.Name) {
				continue
			}
			var selects, bounded bool
			ast.Inspect(fd.Body, func(n ast.Node) bool {
				lit, ok := n.(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					return true
				}
				sql := strings.ToUpper(lit.Value)
				if strings.Contains(sql, "SELECT") {
					selects = true
				}
				if strings.Contains(sql, "LIMIT") {
					bounded = true
				}
				return true
			})
			key := rel + ":" + fd.Name.Name
			if !selects || bounded {
				continue
			}
			if _, ok := unboundedWorkerReadOK[key]; ok {
				continue
			}
			problems = append(problems, fset.Position(fd.Pos()).String()+" "+fd.Name.Name+
				": worker read without LIMIT; read a bounded batch (ordered cursor or FOR UPDATE SKIP LOCKED)")
		}
	})
	sort.Strings(problems)
	for _, p := range problems {
		t.Error(p)
	}
}
