package assistant

import (
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"

	aidom "github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

func TestFromStored_EmptyAndPartialReadAsDefaults(t *testing.T) {
	for _, raw := range []string{`{}`, `{"retention_days": 9999}`, `{"ceiling": "secret"}`, `{"hourly_limit": -3}`} {
		var st StoredSettings
		if err := json.Unmarshal([]byte(raw), &st); err != nil {
			t.Fatal(err)
		}
		got := FromStored(st)
		if got.Enabled || got.Ceiling != aidom.DataClassInternal || got.KeepPrompts {
			t.Fatalf("%s: not fail-closed: %+v", raw, got)
		}
		if got.RetentionDays < MinRetentionDays || got.RetentionDays > MaxRetentionDays || got.HourlyLimit < 0 {
			t.Fatalf("%s: out of bounds: %+v", raw, got)
		}
	}
	// A stored zero limit (unlimited) is kept, not replaced by the default.
	var st StoredSettings
	_ = json.Unmarshal([]byte(`{"enabled": true, "daily_limit": 0}`), &st)
	if got := FromStored(st); !got.Enabled || got.DailyLimit != 0 {
		t.Fatalf("explicit values lost: %+v", got)
	}
}

func TestToStored_RoundTrip(t *testing.T) {
	s := DefaultSettings()
	s.Enabled, s.Ceiling, s.KeepPrompts, s.RetentionDays, s.HourlyLimit, s.DailyLimit = true, aidom.DataClassRestricted, true, 90, 0, 7
	b, err := json.Marshal(s.ToStored())
	if err != nil {
		t.Fatal(err)
	}
	var st StoredSettings
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	if got := FromStored(st); !reflect.DeepEqual(got, s) {
		t.Fatalf("round trip: %+v != %+v", got, s)
	}
}

func TestLoosened(t *testing.T) {
	base := DefaultSettings()
	cases := []struct {
		name   string
		change func(*Settings)
		want   []string
	}{
		{"nothing", func(*Settings) {}, nil},
		{"turn on", func(s *Settings) { s.Enabled = true }, []string{LoosenEnabled}},
		{"raise ceiling", func(s *Settings) { s.Ceiling = aidom.DataClassRestricted }, []string{LoosenCeilingRaised}},
		{"lower ceiling", func(s *Settings) { s.Ceiling = aidom.DataClassPublic }, nil},
		{"keep prompts", func(s *Settings) { s.KeepPrompts = true }, []string{LoosenKeepPrompts}},
		{"longer retention", func(s *Settings) { s.RetentionDays = 31 }, []string{LoosenRetention}},
		{"shorter retention", func(s *Settings) { s.RetentionDays = 1 }, nil},
		{"higher limit", func(s *Settings) { s.HourlyLimit = 31 }, []string{LoosenLimits}},
		{"unlimited", func(s *Settings) { s.DailyLimit = 0 }, []string{LoosenLimits}},
		{"lower limit", func(s *Settings) { s.HourlyLimit = 1 }, nil},
	}
	for _, tc := range cases {
		next := base
		tc.change(&next)
		if got := Loosened(base, next); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
	// From unlimited to a limit is a tightening.
	from := base
	from.DailyLimit = 0
	to := from
	to.DailyLimit = 50
	if got := Loosened(from, to); got != nil {
		t.Errorf("unlimited to 50: %v", got)
	}
}

func TestMessageValidate(t *testing.T) {
	ok := Message{Role: RoleUser, Status: StatusComplete, Content: "hi"}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	for name, m := range map[string]Message{
		"role":    {Role: "system", Status: StatusComplete},
		"status":  {Role: RoleAssistant, Status: "done"},
		"content": {Role: RoleUser, Status: StatusComplete, Content: strings.Repeat("a", MaxContentRunes+1)},
		"steps":   {Role: RoleAssistant, Status: StatusComplete, Steps: make([]Step, MaxSteps+1)},
	} {
		if err := m.Validate(); !errors.Is(err, shared.ErrValidation) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCleanTitle(t *testing.T) {
	if got := CleanTitle("  how many\n open\tcriticals?  "); got != "how many open criticals?" {
		t.Fatalf("got %q", got)
	}
	if got := CleanTitle(strings.Repeat("é", 500)); len([]rune(got)) != MaxTitleRunes {
		t.Fatalf("length %d", len([]rune(got)))
	}
}
