package platformai

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	cst "github.com/openctemio/openctem/server/internal/app/consolesetting/consolesettingtest"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// The platform's model marked as internal
// (docs/specs/ai-internal-platform-model.md).

const (
	internalURL    = "http://10.0.0.5:11434/v1"
	internalOrigin = "http://10.0.0.5:11434"
)

func ownServer() Input {
	return Input{Enabled: true, Provider: llm.ProviderOpenAICompatible, Model: "llama3", BaseURL: internalURL, AllowPrivate: true, Reason: "own server"}
}

var markIt = InternalInput{RunBy: "Example IT", PassesNothingOn: true, Reason: "runs in our data center"}

// marked is a service whose model is marked; version is the setting's.
func marked(t *testing.T) (svc *Service, repo *cst.Repo, audit *cst.Audit, n *cst.Notifier, version int) {
	t.Helper()
	svc, repo, audit, n = newSvc(t, false)
	set, err := svc.Update(context.Background(), cst.SuperAdmin(t), ownServer(), 0, "", "")
	if err != nil {
		t.Fatal(err)
	}
	set, err = svc.MarkInternal(context.Background(), cst.SuperAdmin(t), markIt, set.Version, "", "")
	if err != nil || set.Internal == nil || set.Internal.RunBy != "Example IT" || set.Internal.MarkedBy == nil {
		t.Fatalf("mark: %+v %v", set.Internal, err)
	}
	return svc, repo, audit, n, set.Version
}

func markOf(t *testing.T, svc *Service) string {
	t.Helper()
	m, err := svc.InternalModel(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return m.Mark
}

// R1, R2: scenarios 3 and 4. A refused mark stores and announces nothing.
func TestMarkInternal_Refusals(t *testing.T) {
	ctx := context.Background()
	hosted := Input{Enabled: true, Provider: "claude", Model: "m", APIKey: cst.Strp(apiKey), Reason: "hosted"}
	with := func(change func(*InternalInput)) InternalInput { in := markIt; change(&in); return in }
	for name, c := range map[string]struct {
		set  *Input
		in   InternalInput
		want error
	}{
		"hosted provider": {&hosted, markIt, ErrNotInternal},
		"nothing set":     {nil, markIt, ErrNotInternal},
		"box not ticked":  {ptr(ownServer()), with(func(i *InternalInput) { i.PassesNothingOn = false }), ErrInvalid},
		"no name":         {ptr(ownServer()), with(func(i *InternalInput) { i.RunBy = "  " }), ErrInvalid},
		"long name":       {ptr(ownServer()), with(func(i *InternalInput) { i.RunBy = strings.Repeat("x", 121) }), ErrInvalid},
		"two lines":       {ptr(ownServer()), with(func(i *InternalInput) { i.RunBy = "a\nb" }), ErrInvalid},
		"no reason":       {ptr(ownServer()), with(func(i *InternalInput) { i.Reason = "" }), consolesetting.ErrReasonRequired},
	} {
		t.Run(name, func(t *testing.T) {
			svc, _, audit, _ := newSvc(t, false)
			version := 0
			if c.set != nil {
				got, err := svc.Update(ctx, cst.SuperAdmin(t), *c.set, 0, "", "")
				if err != nil {
					t.Fatal(err)
				}
				version = got.Version
			}
			before := len(audit.Entries)
			if _, err := svc.MarkInternal(ctx, cst.SuperAdmin(t), c.in, version, "", ""); !errors.Is(err, c.want) {
				t.Errorf("error = %v, want %v", err, c.want)
			}
			if markOf(t, svc) != "" || len(audit.Entries) != before {
				t.Error("a refused mark was stored or audited")
			}
		})
	}
	svc, _, _, _ := newSvc(t, true)
	if _, err := svc.MarkInternal(ctx, cst.SuperAdmin(t), markIt, 0, "", ""); !errors.Is(err, ErrLockedByEnvironment) {
		t.Errorf("environment provider: %v", err)
	}
	svc, _, _, _, version := marked(t)
	if _, err := svc.MarkInternal(ctx, cst.SuperAdmin(t), markIt, version-1, "", ""); !errors.Is(err, platformsetting.ErrVersionConflict) {
		t.Errorf("stale version: %v", err)
	}
}

func ptr[T any](v T) *T { return &v }

// R4: scenarios 6 and 7. What ends the mark and what does not.
func TestMarkInternal_EndsWithTheAddress(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		change func(*Input)
		ends   bool
	}{
		"address":           {func(i *Input) { i.BaseURL = "http://10.0.0.6:11434/v1" }, true},
		"provider":          {func(i *Input) { i.Provider, i.BaseURL, i.APIKey = "claude", "", cst.Strp(apiKey) }, true},
		"model":             {func(i *Input) { i.Model = "llama4" }, true},
		"format":            {func(i *Input) { i.Provider = "anthropic_compatible" }, true},
		"key":               {func(i *Input) { i.APIKey = cst.Strp(apiKey) }, false},
		"the same settings": {func(*Input) {}, false},
	} {
		t.Run(name, func(t *testing.T) {
			svc, _, _, _, version := marked(t)
			first := markOf(t, svc)
			in := ownServer()
			c.change(&in)
			got, err := svc.Update(ctx, cst.SuperAdmin(t), in, version, "", "")
			if err != nil {
				t.Fatal(err)
			}
			m, _ := svc.InternalModel(ctx)
			if ended := m.Mark == ""; ended != c.ends || (got.Internal == nil) != c.ends || (m.EndedAt != nil) != c.ends {
				t.Fatalf("ended = %v at %v, want %v", ended, m.EndedAt, c.ends)
			}
			if !c.ends {
				if m.Mark != first {
					t.Error("the mark changed without a new address")
				}
				return
			}
			// The old address again, marked again: another mark.
			back := ownServer()
			back.APIKey = cst.Strp("") // it has none
			got, err = svc.Update(ctx, cst.SuperAdmin(t), back, got.Version, "", "")
			if err != nil {
				t.Fatal(err)
			}
			if markOf(t, svc) != "" {
				t.Fatal("the old address brought the mark back")
			}
			if _, err := svc.MarkInternal(ctx, cst.SuperAdmin(t), markIt, got.Version, "", ""); err != nil {
				t.Fatal(err)
			}
			if again := markOf(t, svc); again == "" || again == first {
				t.Errorf("mark %q after marking again, first was %q", again, first)
			}
		})
	}
}

// R4: turning platform AI off and on keeps the mark; while off nothing is in
// force. Marking twice keeps one mark. Removing it ends it. R8: every change
// is critical and told to every administrator, with address and reason.
func TestMarkInternal_OffOnRemoveAndAudit(t *testing.T) {
	ctx := context.Background()
	svc, _, audit, n, version := marked(t)
	first := markOf(t, svc)
	off := ownServer()
	off.Enabled = false
	got, err := svc.Update(ctx, cst.SuperAdmin(t), off, version, "", "")
	if err != nil {
		t.Fatal(err)
	}
	if markOf(t, svc) != "" {
		t.Error("platform AI is off, but a mark is in force")
	}
	if got, err = svc.Update(ctx, cst.SuperAdmin(t), ownServer(), got.Version, "", ""); err != nil {
		t.Fatal(err)
	}
	if markOf(t, svc) != first {
		t.Error("turning platform AI off and on ended the mark")
	}
	renamed := markIt
	renamed.RunBy = "Example Data Center"
	if got, err = svc.MarkInternal(ctx, cst.SuperAdmin(t), renamed, got.Version, "", ""); err != nil {
		t.Fatal(err)
	}
	if markOf(t, svc) == first {
		t.Error("another operator kept the choices made for the first one")
	}
	audits, notices := len(audit.Entries), n.Count()
	got, err = svc.UnmarkInternal(ctx, cst.SuperAdmin(t), "moved to a provider", got.Version, "", "")
	if err != nil || got.Internal != nil {
		t.Fatalf("remove: %+v %v", got.Internal, err)
	}
	if m, _ := svc.InternalModel(ctx); m.Mark != "" || m.EndedAt == nil {
		t.Errorf("after removing: %+v", m)
	}
	if len(audit.Entries) != audits+1 || n.Count() != notices+1 {
		t.Errorf("removing wrote %d audit rows and %d notices, want one each", len(audit.Entries)-audits, n.Count()-notices)
	}
	all := audit.JSON(t)
	// Host and reason, never the path of the address: it can hold a credential.
	if told := n.All(); !strings.Contains(told, internalOrigin) || strings.Contains(told, internalURL) || !strings.Contains(told, "moved to a provider") {
		t.Errorf("notices = %s", told)
	}
	for _, want := range []string{ActionInternalMarked, ActionInternalRemoved, internalOrigin, "runs in our data center", "moved to a provider", "Example IT"} {
		if !strings.Contains(all, want) {
			t.Errorf("the audit log does not hold %q", want)
		}
	}
}

// R5: the address is given only for the mark in force.
func TestInternalPlatform_OnlyForTheMarkInForce(t *testing.T) {
	ctx := context.Background()
	svc, _, _, _, version := marked(t)
	mark := markOf(t, svc)
	spec, err := svc.InternalPlatform(ctx, mark)
	if err != nil || spec.BaseURL != internalURL || !spec.AllowPrivate || spec.Model != "llama3" {
		t.Fatalf("spec = %+v %v", spec, err)
	}
	for _, other := range []string{"", "another"} {
		if _, err := svc.InternalPlatform(ctx, other); !errors.Is(err, llm.ErrConnectionChanged) {
			t.Errorf("mark %q: %v, want ErrConnectionChanged", other, err)
		}
	}
	moved := ownServer()
	moved.BaseURL = "http://10.0.0.6:11434/v1"
	if _, err := svc.Update(ctx, cst.SuperAdmin(t), moved, version, "", ""); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.InternalPlatform(ctx, mark); !errors.Is(err, llm.ErrConnectionChanged) {
		t.Errorf("after the address changed: %v", err)
	}
}

// The name of the platform's connection changes with provider, address or model, also
// on the way back, and with nothing else.
func TestInternalModel_NamesTheConnection(t *testing.T) {
	ctx := context.Background()
	name := func(st stored) string {
		return tenant.PlatformConnectionName(st.Provider, st.BaseURL, st.Model, st.Moves)
	}
	first := stored{Provider: "openai_compatible", BaseURL: "https://10.0.0.5/v1", Model: "m"}
	save := func(prev stored, f func(*stored)) stored {
		next := prev
		f(&next)
		next.keepMark(prev, time.Now())
		return next
	}
	if key := save(first, func(s *stored) { s.KeyFP, s.Enabled, s.MaxParallel = "k", true, 3 }); name(key) != name(first) {
		t.Error("a new key names another connection")
	}
	for what, f := range map[string]func(*stored){
		"provider": func(s *stored) { s.Provider = "openai" },
		"address":  func(s *stored) { s.BaseURL = "https://10.0.0.6/v1" },
		"model":    func(s *stored) { s.Model = "other" },
	} {
		other := save(first, f)
		back := save(other, func(s *stored) { s.Provider, s.BaseURL, s.Model = first.Provider, first.BaseURL, first.Model })
		if name(other) == name(first) || name(back) == name(first) || name(back) == name(other) {
			t.Errorf("%s: three connections, names %s, %s, %s", what, name(first), name(other), name(back))
		}
	}

	svc, _, _, _ := newSvc(t, false)
	if m, err := svc.InternalModel(ctx); err != nil || m.Platform != "" {
		t.Errorf("nothing set up: %+v %v", m, err)
	}
	if _, err := svc.Update(ctx, cst.SuperAdmin(t), ownServer(), 0, "", ""); err != nil {
		t.Fatal(err)
	}
	if m, err := svc.InternalModel(ctx); err != nil || m.Platform == "" || m.Mark != "" {
		t.Errorf("not marked: %+v %v", m, err)
	}
	pinned, _, _, _ := newSvc(t, true)
	if m, err := pinned.InternalModel(ctx); err != nil || m.Platform == "" || m.Mark != "" {
		t.Errorf("set by the environment: %+v %v", m, err)
	}
}
