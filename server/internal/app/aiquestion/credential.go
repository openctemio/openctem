package aiquestion

import "github.com/openctemio/openctem/server/internal/app/aipolicy"

// holdsLines: the field is lines of a file, or what a tool printed of one.
func holdsLines(f aipolicy.Field) bool {
	return f == aipolicy.FieldFindingSnippet || f == aipolicy.FieldFindingContext || f == aipolicy.FieldFindingFlow || f == aipolicy.FieldFindingOutput
}
