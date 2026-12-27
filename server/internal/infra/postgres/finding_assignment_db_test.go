package postgres

import (
	"context"
	"database/sql"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Who a finding is assigned to is stored together with when, and by whom when a
// person did it. One entry for each function (or variable) that holds SQL
// writing findings.assigned_to; TestFindingAssignment_EveryWriterIsTested keeps
// the list complete.
var assignmentWriters = map[string]func(*assignmentRig) (finding shared.ID, assignee, by string, since time.Time){
	"FindingRepository.Update": func(r *assignmentRig) (shared.ID, string, string, time.Time) {
		f := r.finding()
		r.create(f)
		since := time.Now()
		r.assign(f)
		if err := r.repo.Update(r.ctx, f); err != nil {
			r.t.Fatal(err)
		}
		return f.ID(), r.lan.String(), r.minh.String(), since
	},
	"findingCreateSQL": func(r *assignmentRig) (shared.ID, string, string, time.Time) {
		f, since := r.finding(), time.Now()
		r.assign(f)
		r.create(f)
		return f.ID(), r.lan.String(), r.minh.String(), since
	},
	// The survivor takes over the assignment as it was, not a new one.
	"mergeFindingInto": func(r *assignmentRig) (shared.ID, string, string, time.Time) {
		survivor, loser := r.finding(), r.finding()
		r.create(survivor)
		r.create(loser)
		r.exec(`UPDATE findings SET assigned_to = $2, assigned_by = $3, assigned_at = now() - interval '3 days' WHERE id = $1`,
			loser.ID().String(), r.lan.String(), r.minh.String())
		tx, err := r.db.BeginTx(r.ctx, nil)
		if err != nil {
			r.t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if err := mergeFindingInto(r.ctx, tx, r.tenant.String(), survivor.ID().String(), loser.ID().String(), causeAssetMerge); err != nil {
			r.t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			r.t.Fatal(err)
		}
		return survivor.ID(), r.lan.String(), r.minh.String(), time.Now().Add(-73 * time.Hour)
	},
	"reassignOwnedWork": func(r *assignmentRig) (shared.ID, string, string, time.Time) {
		id := r.heldByLeaver()
		since := time.Now()
		r.offboard(tenant.OffboardPlan{FindingsTo: &r.lan})
		return id, r.lan.String(), r.minh.String(), since
	},
}

type assignmentRig struct {
	t                        *testing.T
	ctx                      context.Context
	db                       *DB
	repo                     *FindingRepository
	tenant, asset, lan, minh shared.ID
	leaver                   *tenant.Membership
}

func newAssignmentRig(t *testing.T) *assignmentRig {
	t.Helper()
	ctx, conn := context.Background(), openGroupsDB(t)
	r := &assignmentRig{t: t, ctx: ctx, db: &DB{DB: conn}, tenant: seedTestTenant(ctx, t, conn)}
	r.repo = NewFindingRepository(r.db)
	r.asset = seedPracticeAsset(ctx, t, conn, r.tenant, "host", false)
	r.lan, r.minh = r.member("member"), r.member("admin")
	leaver, membership := r.member("member"), shared.NewID()
	r.exec(`UPDATE tenant_members SET id = $3 WHERE tenant_id = $1 AND user_id = $2`, r.tenant.String(), leaver.String(), membership.String())
	r.leaver = tenant.ReconstituteMembership(membership, leaver, r.tenant, tenant.RoleMember, nil, time.Now())
	return r
}

func (r *assignmentRig) exec(q string, args ...any) {
	r.t.Helper()
	if _, err := r.db.ExecContext(r.ctx, q, args...); err != nil {
		r.t.Fatalf("%s: %v", q, err)
	}
}

func (r *assignmentRig) member(role string) shared.ID {
	r.t.Helper()
	id := seedGroupsUser(r.ctx, r.t, r.db.DB, "example.com")
	r.exec(`INSERT INTO tenant_members (id, tenant_id, user_id, role) VALUES ($1, $2, $3, $4)`, shared.NewID().String(), r.tenant.String(), id.String(), role)
	return id
}

func (r *assignmentRig) finding() *vulnerability.Finding {
	r.t.Helper()
	return newPracticeFinding(r.t, r.tenant, r.asset, vulnerability.FindingSourceSAST, "semgrep", "")
}

func (r *assignmentRig) create(f *vulnerability.Finding) {
	r.t.Helper()
	if err := r.repo.Create(r.ctx, f); err != nil {
		r.t.Fatal(err)
	}
}

func (r *assignmentRig) assign(f *vulnerability.Finding) {
	r.t.Helper()
	if err := f.Assign(r.lan, r.minh); err != nil {
		r.t.Fatal(err)
	}
}

// heldByLeaver is a finding somebody else assigned, a month ago, to the member
// who leaves.
func (r *assignmentRig) heldByLeaver() shared.ID {
	r.t.Helper()
	f := r.finding()
	r.create(f)
	r.exec(`UPDATE findings SET assigned_to = $2, assigned_by = $2, assigned_at = now() - interval '30 days' WHERE id = $1`,
		f.ID().String(), r.leaver.UserID().String())
	return f.ID()
}

func (r *assignmentRig) offboard(plan tenant.OffboardPlan) {
	r.t.Helper()
	if _, err := NewMemberLifecycleRepository(r.db).Offboard(r.ctx, r.leaver, &r.minh, plan); err != nil {
		r.t.Fatal(err)
	}
}

func (r *assignmentRig) stored(id shared.ID) (to, by sql.NullString, at sql.NullTime) {
	r.t.Helper()
	if err := r.db.QueryRowContext(r.ctx, `SELECT assigned_to::text, assigned_by::text, assigned_at FROM findings WHERE tenant_id = $1 AND id = $2`,
		r.tenant.String(), id.String()).Scan(&to, &by, &at); err != nil {
		r.t.Fatal(err)
	}
	return to, by, at
}

func TestFindingAssignment_KeepsWhenAndByWhom_DB(t *testing.T) {
	for name, write := range assignmentWriters {
		t.Run(name, func(t *testing.T) {
			r := newAssignmentRig(t)
			id, assignee, by, since := write(r)
			to, gotBy, at := r.stored(id)
			if to.String != assignee {
				t.Errorf("assigned to %q, want %s", to.String, assignee)
			}
			// A second of slack: the clocks of the test and of the database.
			if !at.Valid || at.Time.Before(since.Add(-time.Second)) {
				t.Errorf("assigned at %v, want after %v", at, since)
			}
			if gotBy.String != by {
				t.Errorf("assigned by %q, want %s", gotBy.String, by)
			}
		})
	}
	t.Run("put back in the queue", func(t *testing.T) {
		r := newAssignmentRig(t)
		id := r.heldByLeaver()
		r.offboard(tenant.OffboardPlan{UnassignFindings: true})
		if to, by, at := r.stored(id); to.Valid || by.Valid || at.Valid {
			t.Errorf("a finding of nobody keeps to %v, by %v, at %v", to, by, at)
		}
	})
}

var (
	sqlOnFindings   = regexp.MustCompile(`(?i)\b(update|insert\s+into)\s+findings\b`)
	sqlSetsAssignee = regexp.MustCompile(`(?i)(\bset|,)\s*(\w+\.)?assigned_to\s*(=|,|\))`)
	sqlSetsTime     = regexp.MustCompile(`(?i)(\bset|,)\s*(\w+\.)?assigned_at\s*(=|,|\))`)
)

// A new place that writes who a finding is assigned to must write when, and be
// in assignmentWriters.
func TestFindingAssignment_EveryWriterIsTested(t *testing.T) {
	found := map[string]bool{}
	root := filepath.Join("..", "..", "..")
	fset := token.NewFileSet()
	for _, dir := range []string{"internal", "pkg", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			file, err := parser.ParseFile(fset, path, nil, parser.SkipObjectResolution)
			if err != nil {
				return err
			}
			for name, texts := range sqlTexts(file) {
				for _, s := range texts {
					if !sqlOnFindings.MatchString(s) || !sqlSetsAssignee.MatchString(s) {
						continue
					}
					found[name] = true
					if !sqlSetsTime.MatchString(s) {
						t.Errorf("%s (%s) writes findings.assigned_to without assigned_at", name, path)
					}
				}
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for name := range found {
		if assignmentWriters[name] == nil {
			t.Errorf("%s writes findings.assigned_to: add it to assignmentWriters", name)
		}
	}
	for name := range assignmentWriters {
		if !found[name] {
			t.Errorf("%s does not write findings.assigned_to", name)
		}
	}
}

// sqlTexts are the string literals of each top-level declaration, the parts of
// a concatenation joined.
func sqlTexts(file *ast.File) map[string][]string {
	out := map[string][]string{}
	collect := func(name string, n ast.Node) {
		ast.Inspect(n, func(n ast.Node) bool {
			e, ok := n.(ast.Expr)
			if !ok {
				return true
			}
			var parts []string
			switch e := e.(type) {
			case *ast.BasicLit:
			case *ast.BinaryExpr:
				if e.Op != token.ADD {
					return true
				}
			default:
				return true
			}
			ast.Inspect(e, func(n ast.Node) bool {
				if l, ok := n.(*ast.BasicLit); ok && l.Kind == token.STRING {
					if s, err := strconv.Unquote(l.Value); err == nil {
						parts = append(parts, s)
					}
				}
				return true
			})
			out[name] = append(out[name], strings.Join(parts, " "))
			return false
		})
	}
	for _, d := range file.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			name := d.Name.Name
			if d.Recv != nil && len(d.Recv.List) > 0 && slices.Contains([]string{"Update", "Create", "Save"}, name) {
				t := d.Recv.List[0].Type
				if star, ok := t.(*ast.StarExpr); ok {
					t = star.X
				}
				if id, ok := t.(*ast.Ident); ok {
					name = id.Name + "." + name
				}
			}
			collect(name, d)
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				if v, ok := spec.(*ast.ValueSpec); ok && len(v.Names) > 0 {
					collect(v.Names[0].Name, v)
				}
			}
		}
	}
	return out
}
