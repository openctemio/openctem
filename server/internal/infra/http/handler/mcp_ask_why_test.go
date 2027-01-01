package handler

import (
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// An answer that asks says who asks and where a person switches it off; a
// list that may not be made is never turned into a row of links
// (docs/specs/ai-acts.md R8l).

const (
	ownSwitchPath = "/settings/me/connected-apps"
	orgSwitchPath = "/settings/ai/actions"
)

func askingBench(t *testing.T, n int, personAsks bool, pol tenant.MCPSettings) *manyBench {
	t.Helper()
	b := newManyBench(t, n)
	b.h.webBase = "https://console.example.com"
	b.asks, b.policy = personAsks, pol
	return b
}

func TestAsking_SaysWhoAsksAndWhereItIsSwitchedOff(t *testing.T) {
	orgAsks := tenant.MCPSettings{Acts: map[string]string{string(aiact.GroupStatus): string(aiact.WayAsk)}}
	for name, c := range map[string]struct {
		person        bool
		pol           tenant.MCPSettings
		because, page string
	}{
		"the person":                      {person: true, because: "your_setting", page: ownSwitchPath},
		"the organization":                {pol: orgAsks, because: "organization", page: orgSwitchPath},
		"the organization wins":           {person: true, pol: orgAsks, because: "organization", page: orgSwitchPath},
		"the organization asks for lists": {person: true, pol: tenant.MCPSettings{Acts: map[string]string{string(aiact.GroupBulk): string(aiact.WayAsk)}}, because: "organization", page: orgSwitchPath},
	} {
		b := askingBench(t, 2, c.person, c.pol)
		out, text, isErr := b.call(t, bulkPerms, b.args(b.ids...))
		asking, ok := out["asking"].(map[string]any)
		if isErr || !ok {
			t.Errorf("%s: %s", name, text)
			continue
		}
		url, _ := asking["switch_url"].(string)
		say, _ := asking["say_once"].(string)
		if asking["because"] != c.because || !strings.HasPrefix(url, "https://console.example.com"+c.page) || say == "" {
			t.Errorf("%s: %v", name, asking)
		}
		if next, _ := out["next"].(string); !strings.Contains(next, "once") || !strings.Contains(next, "wait") {
			t.Errorf("%s: next %q", name, next)
		}
	}
}

// Nobody asks: nothing waits, for one record and for the most a call takes.
func TestAsking_SwitchOffNoConfirmation(t *testing.T) {
	b := askingBench(t, maxChangeRecords, false, tenant.MCPSettings{})
	out, text, isErr := b.call(t, bulkPerms, b.args(b.ids...))
	if isErr || out["state"] != answerDone || b.conf.asked() != 0 || len(b.moved) != maxChangeRecords || out["asking"] != nil {
		t.Errorf("%.400s, %d confirmations", text, b.conf.asked())
	}
}

// The most a call takes waits as one confirmation, and one press makes it.
func TestAsking_200RecordsOneConfirmation(t *testing.T) {
	b := askingBench(t, maxChangeRecords, true, tenant.MCPSettings{})
	b.conf.perms = bulkPerms // the press reads the connection's rights again
	out, text, isErr := b.call(t, bulkPerms, b.args(b.ids...))
	if isErr || out["status"] != statusConfirmationRequired || b.conf.asked() != 1 || len(b.moved) != 0 {
		t.Fatalf("%.400s, %d confirmations", text, b.conf.asked())
	}
	if _, err := b.press(); err != nil {
		t.Fatal(err)
	}
	if len(b.moved) != maxChangeRecords {
		t.Errorf("%d made", len(b.moved))
	}
	// The same link again changes nothing again.
	if _, err := b.press(); err == nil || len(b.moved) != maxChangeRecords {
		t.Errorf("second press: %v, %d made", err, len(b.moved))
	}
}

// The organization keeps lists from AI: the refusal names that alone, and
// where one record would be asked about it stops at that link.
func TestAsking_ListRefused(t *testing.T) {
	never := tenant.MCPSettings{Acts: map[string]string{string(aiact.GroupBulk): string(aiact.WayNever)}}
	neverAndAsks := tenant.MCPSettings{Acts: map[string]string{
		string(aiact.GroupBulk): string(aiact.WayNever), string(aiact.GroupStatus): string(aiact.WayAsk)}}
	for name, c := range map[string]struct {
		person bool
		pol    tenant.MCPSettings
		page   string // empty: one record is made at once
	}{
		"one runs":                   {pol: never},
		"the person is asked":        {person: true, pol: never, page: ownSwitchPath},
		"the organization asks":      {pol: neverAndAsks, page: orgSwitchPath},
		"both: organization is said": {person: true, pol: neverAndAsks, page: orgSwitchPath},
	} {
		b := askingBench(t, 2, c.person, c.pol)
		_, text, isErr := b.call(t, bulkPerms, b.args(b.ids...))
		if !isErr || b.conf.asked() != 0 || len(b.moved) != 0 || !strings.Contains(text, "does not let AI change many at once") ||
			strings.Contains(text, "user is asked first, or") {
			t.Errorf("%s: %s", name, text)
		}
		inEach := strings.Contains(text, "in each call")
		if c.page == "" {
			if !inEach {
				t.Errorf("%s: %s", name, text)
			}
			continue
		}
		if inEach || !strings.Contains(text, "stop") || !strings.Contains(text, "https://console.example.com"+c.page) {
			t.Errorf("%s: %s", name, text)
		}
	}
}
