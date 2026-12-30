package mcpoauth

import (
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

const findingsWork Scope = "mcp:findings.work"

// The scope for working on findings stands for these permissions and no other:
// it deletes, approves and scans nothing. A change of the list is a change of
// what people agreed to.
func TestFindingsWork_StandsForExactlyThese(t *testing.T) {
	want := []string{
		"findings:assign", "findings:bulk_update", "findings:remediation:write", "findings:severity",
		"findings:status", "findings:triage", "findings:verify",
	}
	if got := Permissions([]Scope{findingsWork}); !slices.Equal(got, want) {
		t.Errorf("it stands for %v, want %v", got, want)
	}
	if !IsWrite(findingsWork) || Title(findingsWork) == "" {
		t.Error("the consent page does not say that it changes data")
	}
	if slices.Contains(ReadScopes(), findingsWork) {
		t.Error("it is offered to every application up front")
	}
	for _, p := range want {
		if aiact.OwnScopeOnly(p) || NeverOverMCP(p) {
			t.Errorf("%s may not be on it", p)
		}
		// "Work for you" already covers it, so nobody loses anything.
		if !slices.Contains(Permissions([]Scope{ScopeWrite}), p) {
			t.Errorf("%s is wider than mcp:write", p)
		}
	}
}

// A connection people allowed before the scope existed does nothing more.
func TestFindingsWork_NoOtherScopeGrew(t *testing.T) {
	want := []string{"findings:comment", "findings:fix_apply", "findings:request", "findings:write"}
	if got := Permissions([]Scope{ScopeWork}); !slices.Equal(got, want) {
		t.Errorf("mcp:work stands for %v, want %v", got, want)
	}
	for _, s := range AllScopes() {
		if s == findingsWork || s == ScopeWrite {
			continue
		}
		for _, p := range Permissions([]Scope{findingsWork}) {
			if slices.Contains(Permissions([]Scope{s}), p) {
				t.Errorf("%s carries %s", s, p)
			}
		}
	}
}

func TestScopesFor_FindingsWork(t *testing.T) {
	for _, p := range []permission.Permission{permission.FindingsStatus, permission.FindingsAssign, permission.RemediationWrite} {
		if got := ScopesFor(string(p)); !slices.Equal(got, []Scope{findingsWork, ScopeWrite}) {
			t.Errorf("ScopesFor(%s) = %v", p, got)
		}
	}
}
