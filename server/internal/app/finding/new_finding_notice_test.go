package finding

import (
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/notification"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// The person who adds a finding is not told about it: the notice to everyone
// names them as the actor, and an owner who adds one on their own asset gets
// no notice at all.
func TestNewFindingNotice_CreatorIsNotTold(t *testing.T) {
	creator, owner := shared.NewID(), shared.NewID()
	f, err := vulnerability.NewFinding(shared.NewID(), shared.NewID(), vulnerability.FindingSourceManual, "manual", vulnerability.SeverityHigh, "Weak password policy")
	if err != nil {
		t.Fatal(err)
	}
	ownedBy := func(id shared.ID) map[string]any {
		return map[string]any{"owner_type": "user", "owner_id": id.String()}
	}
	in := CreateFindingInput{ToolName: "manual", ActorID: creator.String()}

	p, ok := newFindingNotice(f, in, nil)
	if !ok || p.Audience != notification.AudienceAll || p.ActorID == nil || *p.ActorID != creator {
		t.Fatalf("no owner: ok=%v audience=%q actor=%v, want everyone with the creator as actor", ok, p.Audience, p.ActorID)
	}
	p, ok = newFindingNotice(f, in, ownedBy(owner))
	if !ok || p.Audience != notification.AudienceUser || p.AudienceID == nil || *p.AudienceID != owner {
		t.Fatalf("owned by someone else: ok=%v %q %v, want the owner", ok, p.Audience, p.AudienceID)
	}
	if _, ok = newFindingNotice(f, in, ownedBy(creator)); ok {
		t.Fatal("the creator owns the asset and is told about their own finding")
	}
	if p, ok = newFindingNotice(f, CreateFindingInput{ToolName: "manual"}, nil); !ok || p.ActorID != nil {
		t.Fatalf("no known creator: ok=%v actor=%v, want everyone and no actor", ok, p.ActorID)
	}
}
