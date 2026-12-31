package permission_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// templateCatalog is the catalog in display order: where each template is
// offered and, for the ones that are not, what replaces it.
var templateCatalog = []struct {
	id         string
	group      permission.TemplateGroup
	replacedBy string
}{
	{"security-analyst", permission.TemplateFirst, ""},
	{"vulnerability-manager", permission.TemplateFirst, ""},
	{"risk-approver", permission.TemplateFirst, ""},
	{"external-tester", permission.TemplateFirst, ""},
	{"appsec-engineer", permission.TemplateMore, ""},
	{"validation-engineer", permission.TemplateMore, ""},
	{"researcher", permission.TemplateMore, ""},
	{"executive", permission.TemplateMore, ""},
	{"program-lead", permission.TemplateMore, ""},
	{"auditor", permission.TemplateMore, ""},
	{"scan-operator", permission.TemplateAddon, ""},
	{"bounty-triager", permission.TemplateRetired, "security-analyst"},
	{"threat-intel-analyst", permission.TemplateRetired, "security-analyst"},
	{"detection-engineer", permission.TemplateRetired, "security-analyst"},
	{"validation-lead", permission.TemplateRetired, "validation-engineer"},
	{"ci-integrator", permission.TemplateRetired, "viewer"},
	{"sensor-operator", permission.TemplateRetired, "viewer"},
	{"remediation-owner", permission.TemplateRetired, "fixer"},
	{"remediation-lead", permission.TemplateRetired, "fix_lead"},
}

func TestRoleTemplates_Catalog(t *testing.T) {
	got := permission.RoleTemplates()
	if len(got) != len(templateCatalog) {
		t.Fatalf("%d templates, want %d", len(got), len(templateCatalog))
	}
	for i, want := range templateCatalog {
		tpl := got[i]
		if tpl.ID != want.id || tpl.Group != want.group || tpl.ReplacedBy != want.replacedBy {
			t.Errorf("template %d = %s (group %q, replaced by %q), want %s (%q, %q)",
				i, tpl.ID, tpl.Group, tpl.ReplacedBy, want.id, want.group, want.replacedBy)
		}
		if tpl.Offered() != (tpl.Group != permission.TemplateRetired) {
			t.Errorf("%s: offered = %v in group %q", tpl.ID, tpl.Offered(), tpl.Group)
		}
	}
}

// A replacement exists and can itself be chosen.
func TestRoleTemplates_ReplacementsCanBeUsed(t *testing.T) {
	usable := map[string]bool{}
	for _, r := range permission.SystemRoles() {
		usable[r.Slug] = true
	}
	for _, tpl := range permission.RoleTemplates() {
		usable[tpl.ID] = tpl.Offered()
	}
	retired := 0
	for _, tpl := range permission.RoleTemplates() {
		if tpl.Offered() {
			continue
		}
		retired++
		if !usable[tpl.ReplacedBy] || permission.ReplacementName(tpl) == "" {
			t.Errorf("%s: replaced by %q, which cannot be used", tpl.ID, tpl.ReplacedBy)
		}
	}
	if retired == 0 {
		t.Error("no template is retired")
	}
}

// Roles and teams keep the id of the template they were made from, and a team
// that carries an id the catalog does not know can no longer save its access.
// So an id that shipped is never removed.
func TestRoleTemplates_NoIDIsEverRemoved(t *testing.T) {
	for _, want := range templateCatalog {
		if _, ok := permission.RoleTemplateByID(want.id); !ok {
			t.Errorf("template %s was removed: retire it instead", want.id)
		}
	}
}

// A retired template's replacement does everything the old one did, except
// what is listed here. The built-in roles are narrower on purpose and are not
// compared.
func TestRoleTemplates_SupersetsOfWhatTheyReplace(t *testing.T) {
	except := map[string][]permission.Permission{
		"detection-engineer": {
			permission.CompensatingControlsWrite, permission.PentestRead,
			permission.PentestCampaignsRead, permission.PentestFindingsRead,
		},
	}
	for old, repl := range map[string]string{
		"bounty-triager": "security-analyst", "threat-intel-analyst": "security-analyst",
		"detection-engineer": "security-analyst", "validation-lead": "validation-engineer",
		// Not a replacement: the lead does all that the analyst does.
		"security-analyst": "vulnerability-manager",
	} {
		o, _ := permission.RoleTemplateByID(old)
		n, _ := permission.RoleTemplateByID(repl)
		var lacks []permission.Permission
		for _, p := range o.Permissions {
			if !hasPerm(n, p) {
				lacks = append(lacks, p)
			}
		}
		want := slices.Clone(except[old])
		slices.Sort(lacks)
		slices.Sort(want)
		if !slices.Equal(lacks, want) {
			t.Errorf("%s lacks %v of %s, want %v", repl, lacks, old, want)
		}
	}
}

// The analyst does not scan; with the add-on it can create and run a scan, and
// the two together keep the separation of duties. The lead scans, as before.
func TestRoleTemplates_AnalystScansOnlyWithTheAddon(t *testing.T) {
	analyst, _ := permission.RoleTemplateByID("security-analyst")
	addon, _ := permission.RoleTemplateByID("scan-operator")
	lead, _ := permission.RoleTemplateByID("vulnerability-manager")
	if addon.Group != permission.TemplateAddon {
		t.Errorf("scan-operator is in group %q, want the add-on", addon.Group)
	}
	for _, p := range []permission.Permission{permission.ScansWrite, permission.ScansExecute} {
		if hasPerm(analyst, p) {
			t.Errorf("security-analyst holds %s", p)
		}
		if !hasPerm(addon, p) {
			t.Errorf("scan-operator lacks %s", p)
		}
		if !hasPerm(lead, p) {
			t.Errorf("vulnerability-manager lost %s", p)
		}
	}
	both := analyst
	both.ID = "security-analyst with scan-operator"
	both.Permissions = append(slices.Clone(analyst.Permissions), addon.Permissions...)
	checkSeparationOfDuties(t, both)
}

// Restarts and updates are for owners and administrators, so the template does
// not promise them.
func TestRoleTemplates_SensorOperatorPromisesNoRestart(t *testing.T) {
	tpl, _ := permission.RoleTemplateByID("sensor-operator")
	if strings.Contains(tpl.Description, "queues commands such as a restart") {
		t.Errorf("sensor-operator promises what the server refuses: %s", tpl.Description)
	}
	if !strings.Contains(tpl.Description, "health check") {
		t.Errorf("sensor-operator does not say what it may send: %s", tpl.Description)
	}
}
