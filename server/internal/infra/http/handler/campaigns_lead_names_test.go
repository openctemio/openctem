package handler

import (
	"context"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type fakeNamer struct {
	calls  int
	asked  []string
	tenant shared.ID
	names  map[string]string
	err    error
}

func (f *fakeNamer) MemberNames(_ context.Context, tenantID shared.ID, ids []string) (map[string]string, error) {
	f.calls++
	f.asked = append(f.asked, ids...)
	f.tenant = tenantID
	if f.err != nil {
		return nil, f.err
	}
	out := map[string]string{}
	for _, id := range ids {
		if n, ok := f.names[id]; ok {
			out[id] = n
		}
	}
	return out, nil
}

func (f *fakeNamer) GroupNames(context.Context, shared.ID, []string) (map[string]string, error) {
	return map[string]string{}, nil
}

func leadItems() []CampaignListItem {
	return []CampaignListItem{
		{Kind: "fix", ID: "f1", LeadID: "member-1"},
		{Kind: "fix", ID: "f2", LeadID: "member-1"},
		{Kind: "fix", ID: "f3", LeadID: "former-or-foreign"},
		{Kind: "fix", ID: "f4"},
		{Kind: "test", ID: "t1", LeadID: "member-2", LeadName: "Already named"},
	}
}

func TestNameFixLeads(t *testing.T) {
	tenant := shared.NewID()
	namer := &fakeNamer{names: map[string]string{"member-1": "Lena Lead"}}
	h := &CampaignsHandler{fix: &RemediationCampaignHandler{memberNames: namer}, logger: logger.NewNop()}
	items := leadItems()
	h.nameFixLeads(context.Background(), tenant.String(), items)

	if items[0].LeadName != "Lena Lead" || items[1].LeadName != "Lena Lead" {
		t.Fatalf("members' leads not named: %+v", items[:2])
	}
	// An owner who left, or of another organization, is not named.
	if items[2].LeadName != "" {
		t.Fatalf("unknown owner got a name: %q", items[2].LeadName)
	}
	if items[3].LeadName != "" || items[4].LeadName != "Already named" {
		t.Fatalf("other rows changed: %+v", items[3:])
	}
	// One query for the page, tenant of the caller, each fix owner once, no test lead.
	if namer.calls != 1 || namer.tenant != tenant {
		t.Fatalf("calls=%d tenant=%v", namer.calls, namer.tenant)
	}
	if len(namer.asked) != 2 {
		t.Fatalf("asked %v, want the two distinct fix owners", namer.asked)
	}
}

func TestNameFixLeadsLookupFailureLeavesPageUnnamed(t *testing.T) {
	namer := &fakeNamer{err: errors.New("db down")}
	h := &CampaignsHandler{fix: &RemediationCampaignHandler{memberNames: namer}, logger: logger.NewNop()}
	items := leadItems()
	h.nameFixLeads(context.Background(), shared.NewID().String(), items)
	if items[0].LeadName != "" {
		t.Fatal("a failed lookup must not name anyone")
	}
}

func TestNameFixLeadsNoNamerOrNoFix(t *testing.T) {
	items := leadItems()
	(&CampaignsHandler{logger: logger.NewNop()}).nameFixLeads(context.Background(), shared.NewID().String(), items)
	(&CampaignsHandler{fix: &RemediationCampaignHandler{}, logger: logger.NewNop()}).nameFixLeads(context.Background(), shared.NewID().String(), items)
	if items[0].LeadName != "" {
		t.Fatal("no namer, no names")
	}
}
