package postgres

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// auditLogReaders are the files that read audit_logs, with how many times and
// why no organization reads a platform administrator through them. A file with
// masks shows an actor and has to contain that text.
var auditLogReaders = map[string]struct { //nolint:gochecknoglobals // test table
	reads int
	masks string
	why   string
}{
	"internal/infra/postgres/audit_repository.go":             {7, "MarkPlatformActor()", "the log itself, taken through ForOrganization by the audit service; the rest count or read the chain"},
	"internal/infra/postgres/sensor_event_repository.go":      {1, "HidePlatformPerson(", "the timeline of a sensor"},
	"internal/infra/postgres/security_overview_repository.go": {1, "ReadableActor(", "who last changed a security setting"},
	"internal/infra/postgres/audit_retention_repository.go":   {3, "", "the archive and the chain, on the server only"},
	"internal/infra/postgres/approver_change.go":              {1, "", "the time of an entry"},
	"internal/infra/postgres/ai_access_repository.go":         {1, "", "when a member's API key was last used; reads no actor of an entry"},
	"internal/infra/postgres/sensor_upgrade_check.go":         {1, "", "a count for the upgrade"},
	"internal/infra/postgres/ci_coverage_repository.go":       {3, "", "refused pipeline tokens, which no administrator writes"},
	"cmd/chainaudit/main.go":                                  {1, "", "checks the chain, on the server only"},
}

var (
	readsAuditLogs = regexp.MustCompile(`(?i)\b(?:FROM|JOIN)\s+(?:public\.)?"?audit_logs\b`)
	// callsAuditRepo: reading entries from the repository, past the service.
	callsAuditRepo = regexp.MustCompile(`(?i)\baudit(?:Repo|Repository)?\.(?:GetByTenantAndID|GetLatestByResource|ListByActor|ListByResource|ExportBatch)\(`)
)

// A new way to read the audit log fails here until somebody has decided what it
// shows an organization of a platform administrator
// (docs/specs/organization-log-names-no-administrator.md).
func TestOrganizationLog_EveryReaderIsKnown(t *testing.T) {
	root := filepath.Join("..", "..", "..")
	found := map[string]int{}
	for _, dir := range []string{"cmd", "internal", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") ||
				strings.HasSuffix(filepath.Dir(path), "chaintest") {
				return err
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if callsAuditRepo.Match(raw) && !strings.HasPrefix(rel, "internal/app/audit/") {
				t.Errorf("%s reads entries from the audit repository: read them through the audit service, which leaves out the administrator", rel)
			}
			if n := len(readsAuditLogs.FindAll(raw, -1)); n > 0 {
				found[rel] = n
				if m := auditLogReaders[rel].masks; !strings.Contains(string(raw), m) {
					t.Errorf("%s shows an actor without %s", rel, m)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for file, n := range found {
		if known := auditLogReaders[file].reads; known != n {
			t.Errorf("%s reads audit_logs %d times, known: %d. If it shows an actor, address or metadata to an organization, "+
				"leave out the administrator, then update auditLogReaders", file, n, known)
		}
	}
	for file := range auditLogReaders {
		if found[file] == 0 {
			t.Errorf("%s no longer reads audit_logs: take it off auditLogReaders", file)
		}
	}
}
