package tenantai

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/aibundle"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/aimask"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

type fakeOwnNames struct {
	own     []string
	known   bool
	err     error
	tenant  shared.ID
	asked   []string
	lookups int
}

func (f *fakeOwnNames) OwnNames(_ context.Context, id shared.ID, names []string) ([]string, bool, error) {
	f.tenant, f.asked = id, names
	f.lookups++
	return f.own, f.known, f.err
}

// An identifier in code is readable only when the organization's names could be
// looked up and it is none of them.
func TestBundleInput_NamesInCode(t *testing.T) {
	const code = "import com.globex.app\nrun(req.query.name)"
	for name, tc := range map[string]struct {
		names *fakeOwnNames
		keep  bool
	}{
		"looked up": {&fakeOwnNames{own: []string{"globex.com"}, known: true}, true},
		"not known": {&fakeOwnNames{own: []string{"globex.com"}}, false},
		"not read":  {&fakeOwnNames{known: true, err: errors.New("away")}, false},
		"not wired": {nil, false},
	} {
		t.Run(name, func(t *testing.T) {
			s, _, tA, _, f, _ := maskingFixture(t)
			if tc.names != nil {
				s.SetOwnNames(tc.names)
			}
			f.SetSnippet(code)
			f.SetLocation("a.py", 1, 2, 0, 0)
			in, err := s.BundleInput(context.Background(), tA, f, aipolicy.ClassRestricted, tenant.AIConnection{}, make([]byte, aimask.KeySize))
			if err != nil {
				t.Fatal(err)
			}
			m, err := aibundle.NewMasker(in)
			if err != nil {
				t.Fatal(err)
			}
			got := m.MaskCode(code, "a.py")
			if strings.Contains(got, "com.globex.app") || strings.Contains(got, "req.query.name") != tc.keep {
				t.Errorf("got %s", got)
			}
			if tc.names != nil && (tc.names.tenant != tA || !slices.Contains(tc.names.asked, "globex.com")) {
				t.Errorf("asked %v for %s", tc.names.asked, tc.names.tenant)
			}
		})
	}
}

// SECURITY (secret-finding-lines R15): nothing of a secret finding's code is
// looked up or handed on as a name.
func TestBundleInput_NoNamesOfASecretFinding(t *testing.T) {
	for name, tc := range map[string]struct {
		source vulnerability.FindingSource
		kind   vulnerability.FindingType
		looks  int
	}{
		"by type":   {vulnerability.FindingSourceSAST, vulnerability.FindingTypeSecret, 0},
		"by source": {vulnerability.FindingSourceSecret, vulnerability.FindingTypeVulnerability, 0},
		"no secret": {vulnerability.FindingSourceSAST, vulnerability.FindingTypeVulnerability, 1},
	} {
		t.Run(name, func(t *testing.T) {
			s, _, tA, _, _, _ := maskingFixture(t)
			names := &fakeOwnNames{own: []string{"globex.com"}, known: true}
			s.SetOwnNames(names)
			f, err := vulnerability.NewFinding(tA, shared.NewID(), tc.source, "tool", vulnerability.SeverityHigh, "m")
			if err != nil {
				t.Fatal(err)
			}
			f.SetFindingType(tc.kind)
			f.SetSnippet("import com.globex.app")
			f.SetContextSnippet("import com.globex.app\nimport com.globex.more")
			f.SetLocation("a.py", 1, 2, 0, 0)
			in, err := s.BundleInput(context.Background(), tA, f, aipolicy.ClassRestricted, tenant.AIConnection{}, make([]byte, aimask.KeySize))
			if err != nil {
				t.Fatal(err)
			}
			if names.lookups != tc.looks || (len(in.CheckedNames) > 0) != (tc.looks > 0) {
				t.Errorf("%d lookups, asked %v, handed on %v", names.lookups, names.asked, in.CheckedNames)
			}
		})
	}
}

// The lines around go to the model as well, so their names are looked up too.
func TestBundleInput_NamesInTheLinesAround(t *testing.T) {
	s, _, tA, _, f, _ := maskingFixture(t)
	names := &fakeOwnNames{known: true}
	s.SetOwnNames(names)
	f.SetSnippet("run(req.query.name)")
	f.SetContextSnippet("import com.globex.app\nrun(req.query.name)")
	f.SetLocation("a.py", 2, 2, 0, 0)
	if _, err := s.BundleInput(context.Background(), tA, f, aipolicy.ClassRestricted, tenant.AIConnection{}, make([]byte, aimask.KeySize)); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(names.asked, "globex.com") {
		t.Errorf("asked %v", names.asked)
	}
}

// So does the code of the data flow, each piece read as the language of its file. A
// step of a secret finding is not looked at.
func TestBundleInput_NamesInTheDataFlow(t *testing.T) {
	for _, secret := range []bool{false, true} {
		s, _, tA, _, f, _ := maskingFixture(t)
		names := &fakeOwnNames{known: true}
		s.SetOwnNames(names)
		f.SetSnippet("")
		f.SetContextSnippet("")
		f.SetDataFlows([]vulnerability.DataFlow{{Steps: []vulnerability.DataFlowStep{{LocationType: "source", Location: &vulnerability.FindingLocation{
			Path: "lib/a.py", StartLine: 2, ContextSnippet: "import com.globex.app\nrun(req.query.name)", ContextStartLine: 1}}}}})
		if secret {
			f.SetFindingType(vulnerability.FindingTypeSecret)
		}
		if _, err := s.BundleInput(context.Background(), tA, f, aipolicy.ClassRestricted, tenant.AIConnection{}, make([]byte, aimask.KeySize)); err != nil {
			t.Fatal(err)
		}
		if slices.Contains(names.asked, "globex.com") == secret {
			t.Errorf("secret %v: asked %v", secret, names.asked)
		}
	}
}
