package onboarding

import "testing"

func TestDomainNoticeMessages(t *testing.T) {
	m := domainJoinedMessage("a@corp.example", "viewer", "corp.example")
	if m.Code != "onboarding.domain_joined" || m.Params["email"] != "a@corp.example" || m.Params["role"] != "viewer" || m.Params["domain"] != "corp.example" {
		t.Errorf("joined = %+v", m)
	}
	r := domainRequestMessage("a@corp.example", "corp.example")
	if r.Code != "onboarding.join_requested" || r.Params["email"] != "a@corp.example" || r.Params["domain"] != "corp.example" {
		t.Errorf("requested = %+v", r)
	}
}

// The English notice names the role as the pages do, not by its stored key.
func TestDomainJoinedBody(t *testing.T) {
	for role, want := range map[string]string{"fixer": "Remediator", "viewer": "viewer", "member": "member"} {
		got := domainJoinedBody("a@corp.example", role, "corp.example")
		if got != "a@corp.example joined as "+want+" through the verified domain corp.example." {
			t.Errorf("%s: %q", role, got)
		}
	}
}
