package aibundle

import (
	"slices"

	"github.com/openctemio/openctem/server/internal/app/aievidence"
	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	"github.com/openctemio/openctem/server/pkg/aimask"
)

// addEvidence adds what a scanner recorded, masked, and returns the facts the
// model has to know about it. The ceiling is asked again here.
func (bd *Bundle) addEvidence(in Input, m *aimask.Masker) []string {
	if in.Evidence == nil || carriesSecret(in.Finding) {
		return nil
	}
	ev := in.Evidence.Mask(m)
	for _, p := range ev.Parts {
		class := aipolicy.ClassOf(p.Field)
		if !class.AtMost(in.Ceiling) {
			bd.FieldsWithheld = append(bd.FieldsWithheld, p.Field)
			continue
		}
		bd.Fields = append(bd.Fields, Field{Name: p.Field, Class: class, Value: p.Text, Untrusted: true})
		bd.FieldsSent = append(bd.FieldsSent, p.Field)
		if !class.AtMost(bd.DataClass) {
			bd.DataClass = class
		}
	}
	for _, miss := range ev.Missing {
		if miss.Reason != aievidence.ReasonNone && !slices.Contains(bd.FieldsSent, miss.Field) && !slices.Contains(bd.FieldsWithheld, miss.Field) {
			bd.FieldsWithheld = append(bd.FieldsWithheld, miss.Field)
		}
	}
	bd.InjectionSuspected = bd.InjectionSuspected || ev.Suspicious
	slices.Sort(bd.FieldsWithheld)
	return ev.Notes(in.Ceiling)
}
