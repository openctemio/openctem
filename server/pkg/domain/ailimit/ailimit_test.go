package ailimit

import (
	"math"
	"reflect"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

func n(v int) *int { return &v }

func TestOnlyTightens_EveryField(t *testing.T) {
	triage := func(on bool, delay int, sev ...string) tenant.AutoTriagePolicy {
		return tenant.AutoTriagePolicy{Enabled: on, DelaySeconds: delay, Severities: sev}
	}
	useCase := func(m aianalysis.UseCaseMode, c aianalysis.DataClass, conf float64) aianalysis.UseCaseSetting {
		return aianalysis.UseCaseSetting{Mode: m, Ceiling: c, MinConfidence: conf}
	}
	own := assistant.Settings{Enabled: true, Ceiling: aianalysis.DataClassInternal, RetentionDays: 30, HourlyLimit: 30, DailyLimit: 200}
	with := func(change func(*assistant.Settings)) assistant.Settings {
		s := own
		change(&s)
		return s
	}
	const (
		off, suggest, auto    = aianalysis.UseCaseOff, aianalysis.UseCaseSuggest, aianalysis.UseCaseAutoApply
		public, inner, secret = aianalysis.DataClassPublic, aianalysis.DataClassInternal, aianalysis.DataClassRestricted
	)
	chosen := func(c *tenant.AITopLevel) aianalysis.UseCaseSetting {
		return aianalysis.UseCaseSetting{Mode: suggest, Ceiling: secret, MinConfidence: .9, RestrictedFor: c}
	}
	m1, m2 := &tenant.AITopLevel{Connection: tenant.AIConnectionOwn, Model: "m1"}, &tenant.AITopLevel{Connection: tenant.AIConnectionOwn, Model: "m2"}
	alsoM1 := *m1
	for _, c := range []struct {
		name          string
		before, after any
		want          bool
	}{
		{"nothing changed", own, own, true},
		{"triage off", triage(true, 60, "critical", "high"), triage(false, 60, "critical", "high"), true},
		{"triage on", triage(false, 60, "critical"), triage(true, 60, "critical"), false},
		{"fewer severities", triage(true, 60, "critical", "high"), triage(true, 60, "critical"), true},
		{"more severities", triage(true, 60, "critical"), triage(true, 60, "critical", "low"), false},
		{"more severities while it is off", triage(false, 60, "critical"), triage(false, 60, "critical", "low"), false},
		{"more severities while turning it off", triage(true, 60, "critical"), triage(false, 60, "critical", "low"), false},
		{"longer delay", triage(true, 60, "critical"), triage(true, 90, "critical"), false},
		{"shorter delay", triage(true, 60, "critical"), triage(true, 30, "critical"), false},
		{"use case off", useCase(auto, inner, .9), useCase(off, inner, .9), true},
		{"use case back to suggest", useCase(auto, inner, .9), useCase(suggest, inner, .9), true},
		{"use case applies on its own", useCase(suggest, inner, .9), useCase(auto, inner, .9), false},
		{"use case on again", useCase(off, inner, .9), useCase(suggest, inner, .9), false},
		{"unknown mode", useCase(suggest, inner, .9), useCase("other", inner, .9), false},
		{"lower ceiling", useCase(suggest, inner, .9), useCase(suggest, public, .9), true},
		{"public to internal", useCase(suggest, public, .9), useCase(suggest, inner, .9), false},
		{"higher ceiling while it is off", useCase(off, inner, .9), useCase(off, secret, .9), false},
		{"unknown ceiling", useCase(suggest, inner, .9), useCase(suggest, "other", .9), false},
		{"higher confidence", useCase(suggest, inner, .8), useCase(suggest, inner, .9), true},
		{"lower confidence without applying", useCase(suggest, inner, .9), useCase(suggest, inner, .8), false},
		{"confidence that is no number", useCase(suggest, inner, .9), useCase(suggest, inner, math.NaN()), false},
		{"restricted for the same connection", chosen(m1), chosen(&alsoM1), true},
		{"restricted for no connection any more", chosen(m1), chosen(nil), true},
		{"restricted for a connection", chosen(nil), chosen(m1), false},
		{"restricted for another connection", chosen(m1), chosen(m2), false},
		{"assistant, restricted for a connection", own, with(func(s *assistant.Settings) { s.RestrictedFor = m1 }), false},
		{"assistant, choice cleared", with(func(s *assistant.Settings) { s.RestrictedFor = m1 }), own, true},
		{"changes paused", aianalysis.Autonomy{PerHour: n(5)}, aianalysis.Autonomy{Paused: true, PerHour: n(5)}, true},
		{"changes resumed", aianalysis.Autonomy{Paused: true}, aianalysis.Autonomy{}, false},
		{"limit set", aianalysis.Autonomy{}, aianalysis.Autonomy{PerHour: n(5), PerDay: n(0)}, true},
		{"limit gone", aianalysis.Autonomy{PerDay: n(5)}, aianalysis.Autonomy{}, false},
		{"limit higher", aianalysis.Autonomy{PerDay: n(5)}, aianalysis.Autonomy{PerDay: n(6)}, false},
		{"paused, and a limit higher", aianalysis.Autonomy{PerDay: n(5)}, aianalysis.Autonomy{Paused: true, PerDay: n(6)}, false},
		{"assistant off", own, with(func(s *assistant.Settings) { s.Enabled = false }), true},
		{"assistant on", with(func(s *assistant.Settings) { s.Enabled = false }), own, false},
		{"assistant ceiling", own, with(func(s *assistant.Settings) { s.Ceiling = secret }), false},
		{"prompts kept", own, with(func(s *assistant.Settings) { s.KeepPrompts = true }), false},
		{"kept shorter", own, with(func(s *assistant.Settings) { s.RetentionDays = 7 }), true},
		{"kept longer", own, with(func(s *assistant.Settings) { s.RetentionDays = 31 }), false},
		{"fewer questions", own, with(func(s *assistant.Settings) { s.HourlyLimit = 1 }), true},
		{"0 questions is no limit", own, with(func(s *assistant.Settings) { s.HourlyLimit = 0 }), false},
		{"no limit to a limit", with(func(s *assistant.Settings) { s.DailyLimit = 0 }), own, true},
		{"queue paused", Queue{}, Queue{Paused: true}, true},
		{"queue resumed", Queue{Paused: true}, Queue{}, false},
		{"two kinds of setting", Queue{}, own, false},
		{"a setting without rules", struct{ A int }{1}, struct{ A int }{1}, false},
		{"nothing", nil, nil, false},
		{"nothing before", nil, own, false},
	} {
		if got := OnlyTightens(c.before, c.after); got != c.want {
			t.Errorf("%s: OnlyTightens = %v, want %v", c.name, got, c.want)
		}
	}
}

// Whatever needs the code of an owner or administrator is never "only tightens".
func TestOnlyTightens_NeverWhatAsksForTheCode(t *testing.T) {
	modes := []aianalysis.UseCaseMode{aianalysis.UseCaseOff, aianalysis.UseCaseSuggest, aianalysis.UseCaseAutoApply}
	classes := []aianalysis.DataClass{aianalysis.DataClassPublic, aianalysis.DataClassInternal, aianalysis.DataClassRestricted}
	var cases []aianalysis.UseCaseSetting
	for _, m := range modes {
		for _, c := range classes {
			for _, conf := range []float64{.7, .9} {
				cases = append(cases, aianalysis.UseCaseSetting{Mode: m, Ceiling: c, MinConfidence: conf})
			}
		}
	}
	var asked int
	for _, b := range cases {
		for _, a := range cases {
			if len(aianalysis.UseCaseLoosened(b, a)) == 0 {
				continue
			}
			if asked++; OnlyTightens(b, a) {
				t.Errorf("use case %+v to %+v asks for the code and counts as tightening", b, a)
			}
		}
	}
	var sets []assistant.Settings
	for i := range 1 << 6 {
		pick := func(bit, low, high int) int {
			if i&(1<<bit) != 0 {
				return high
			}
			return low
		}
		sets = append(sets, assistant.Settings{Enabled: i&1 != 0, KeepPrompts: i&2 != 0, Ceiling: classes[pick(2, 1, 2)],
			RetentionDays: pick(3, 7, 30), HourlyLimit: pick(4, 0, 30), DailyLimit: pick(5, 0, 200)})
	}
	for _, b := range sets {
		for _, a := range sets {
			if len(assistant.Loosened(b, a)) == 0 {
				continue
			}
			if asked++; OnlyTightens(b, a) {
				t.Errorf("assistant %+v to %+v asks for the code and counts as tightening", b, a)
			}
		}
	}
	if asked == 0 {
		t.Fatal("no change asked for the code: the test compares nothing")
	}
}

// A field added to one of the settings needs a rule here: until then every
// change of that setting counts as loosening.
func TestOnlyTightens_EveryStoredFieldHasARule(t *testing.T) {
	if len(rules) != 5 {
		t.Errorf("%d settings have rules, want 5", len(rules))
	}
	for typ, fields := range rules {
		for i := range typ.NumField() {
			if fields[typ.Field(i).Name] == nil {
				t.Errorf("%s.%s has no rule", typ, typ.Field(i).Name)
			}
		}
		for name := range fields {
			if _, ok := typ.FieldByName(name); !ok {
				t.Errorf("%s has a rule for %s, which it does not have", typ, name)
			}
		}
	}
	type grown struct{ Paused, More bool }
	typ := reflect.TypeFor[grown]()
	rules[typ] = map[string]rule{"Paused": turnedOnOnly}
	defer delete(rules, typ)
	if OnlyTightens(grown{}, grown{}) {
		t.Error("a field without a rule does not count as loosening")
	}
}
