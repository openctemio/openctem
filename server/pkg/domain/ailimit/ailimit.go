// Package ailimit decides whether a change of an AI setting only tightens it:
// the one question behind the permission to pause AI and lower its limits
// (docs/specs/ai-rights.md, R7).
package ailimit

import (
	"reflect"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/pkg/domain/aianalysis"
	"github.com/openctemio/openctem/server/pkg/domain/assistant"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// Authority is what the person changing a setting may do with it. The zero value
// may only tighten.
type Authority bool

const (
	// TightenOnly: turn off, pause and lower.
	TightenOnly Authority = false
	// MayLoosen: owners and administrators.
	MayLoosen Authority = true
)

// Queue is the switch of the organization's AI queue.
type Queue struct{ Paused bool }

// rule reports whether a field's value after the change is no wider than before.
// It answers false for a value it cannot order.
type rule func(before, after any) bool

// rules hold every field of the five settings. A field counts whether or not the
// setting is on: a wider value stored now would apply when it is turned on.
var rules = map[reflect.Type]map[string]rule{ //nolint:gochecknoglobals // fixed policy table
	reflect.TypeFor[tenant.AutoTriagePolicy](): {
		"Enabled":      turnedOffOnly,
		"Severities":   fewer,
		"DelaySeconds": same,
		"By":           setByServer,
	},
	reflect.TypeFor[aianalysis.UseCaseSetting](): stamped(map[string]rule{
		"Mode":               lowerMode,
		"Ceiling":            lowerCeiling,
		"MinConfidence":      higherConfidence,
		"RestrictedFor":      keptOrCleared,
		"RestrictedEnded":    setByServer,
		"AutoApplySince":     setByServer,
		"DowngradedAt":       setByServer,
		"DowngradeReason":    setByServer,
		"DowngradeDecisions": setByServer,
		"DowngradeOverrides": setByServer,
	}),
	reflect.TypeFor[aianalysis.Autonomy](): stamped(map[string]rule{
		"Paused":   turnedOnOnly,
		"PausedAt": setByServer,
		"PausedBy": setByServer,
		"PerHour":  lowerOptional,
		"PerDay":   lowerOptional,
	}),
	reflect.TypeFor[assistant.Settings](): stamped(map[string]rule{
		"Enabled":         turnedOffOnly,
		"Ceiling":         lowerCeiling,
		"KeepPrompts":     turnedOffOnly,
		"RetentionDays":   lower,
		"HourlyLimit":     lowerZeroIsNone,
		"DailyLimit":      lowerZeroIsNone,
		"RestrictedFor":   keptOrCleared,
		"RestrictedEnded": setByServer,
	}),
	reflect.TypeFor[Queue](): {"Paused": turnedOnOnly},
}

// stamped adds who changed the setting and when.
func stamped(fields map[string]rule) map[string]rule {
	fields["UpdatedAt"], fields["UpdatedBy"] = setByServer, setByServer
	return fields
}

// OnlyTightens reports whether after is nowhere wider than before. Unsure is no:
// an unknown setting, a field without a rule, a value that cannot be ordered.
func OnlyTightens(before, after any) bool {
	b, a := reflect.ValueOf(before), reflect.ValueOf(after)
	if !b.IsValid() || !a.IsValid() || b.Type() != a.Type() {
		return false
	}
	fields, ok := rules[b.Type()]
	if !ok {
		return false
	}
	for i := range b.NumField() {
		f := b.Type().Field(i)
		tightens := fields[f.Name]
		if tightens == nil || !f.IsExported() || !tightens(b.Field(i).Interface(), a.Field(i).Interface()) {
			return false
		}
	}
	return true
}

// setByServer is a field no request sets: who changed the setting and when.
func setByServer(_, _ any) bool { return true }

func same(before, after any) bool { return before == after }

// keptOrCleared: the connection restricted data was chosen for. Naming one, or
// another one, sends that data somewhere new.
func keptOrCleared(before, after any) bool {
	b, ok := before.(*tenant.AITopLevel)
	a, ok2 := after.(*tenant.AITopLevel)
	return ok && ok2 && (a == nil || b != nil && *a == *b)
}

func turnedOffOnly(before, after any) bool {
	b, ok := before.(bool)
	a, ok2 := after.(bool)
	return ok && ok2 && (b || !a)
}

func turnedOnOnly(before, after any) bool {
	b, ok := before.(bool)
	a, ok2 := after.(bool)
	return ok && ok2 && (a || !b)
}

func lower(before, after any) bool {
	b, ok := before.(int)
	a, ok2 := after.(int)
	return ok && ok2 && a <= b
}

// lowerZeroIsNone orders limits where 0 is no limit, the highest.
func lowerZeroIsNone(before, after any) bool {
	b, ok := before.(int)
	a, ok2 := after.(int)
	return ok && ok2 && (b == 0 || a != 0 && a <= b)
}

// lowerOptional orders limits where nil is no limit, the highest.
func lowerOptional(before, after any) bool {
	b, ok := before.(*int)
	a, ok2 := after.(*int)
	return ok && ok2 && (b == nil || a != nil && *a <= *b)
}

func fewer(before, after any) bool {
	b, ok := before.([]string)
	a, ok2 := after.([]string)
	return ok && ok2 && !slices.ContainsFunc(a, func(s string) bool {
		return !slices.ContainsFunc(b, func(had string) bool { return strings.EqualFold(had, s) })
	})
}

func lowerMode(before, after any) bool {
	order := []aianalysis.UseCaseMode{aianalysis.UseCaseOff, aianalysis.UseCaseSuggest, aianalysis.UseCaseAutoApply}
	b, ok := before.(aianalysis.UseCaseMode)
	a, ok2 := after.(aianalysis.UseCaseMode)
	was, is := slices.Index(order, b), slices.Index(order, a)
	return ok && ok2 && was >= 0 && is >= 0 && is <= was
}

// lowerCeiling orders the most sensitive data that is sent. Rank 0 is unknown.
func lowerCeiling(before, after any) bool {
	b, ok := before.(aianalysis.DataClass)
	a, ok2 := after.(aianalysis.DataClass)
	return ok && ok2 && b.Rank() > 0 && a.Rank() > 0 && a.Rank() <= b.Rank()
}

// higherConfidence: a value that is no number is not higher than any.
func higherConfidence(before, after any) bool {
	b, ok := before.(float64)
	a, ok2 := after.(float64)
	return ok && ok2 && a >= b
}
