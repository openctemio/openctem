// Package findingdetails builds what a connected AI application outside the
// platform may read about one finding beyond its title and scores: the
// description, the place and the evidence, cleaned.
//
// It does not decide whether the caller may read them: the organization's
// switch, the person's consent, the data scope and the campaign rules are
// checked before (internal/infra/http/handler). See
// docs/specs/mcp-finding-details.md.
package findingdetails

import (
	"context"

	"github.com/openctemio/openctem/server/internal/app/aievidence"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

// Part is one part of a finding an application may ask for.
type Part string

const (
	PartDescription Part = "description"
	PartLocation    Part = "location"
	PartEvidence    Part = "evidence"
)

// Parts are all parts, in the order they are answered.
var Parts = []Part{PartDescription, PartLocation, PartEvidence}

// Limits of the texts, in characters and lines.
const (
	MaxDescription = 4000
	MaxCodeLines   = 60
)

// Reason says why a part, or a text of it, is not there. It holds no value.
type Reason string

const (
	ReasonSecretFinding Reason = "secret_finding"
	ReasonNotShared     Reason = "not_shared"
	ReasonLogin         Reason = "login"
	ReasonUnsafe        Reason = "unsafe"
	ReasonCut           Reason = "cut"
	ReasonNone          Reason = "none"
)

// LeftOut names a part, or a text of the evidence, that is not there or not whole.
type LeftOut struct {
	Part   string `json:"part"`
	Reason Reason `json:"reason"`
}

// Location is where the finding is.
type Location struct {
	Address string `json:"address,omitempty"`
	File    string `json:"file,omitempty"`
	Line    int    `json:"line,omitempty"`
}

// Texts are the recorded texts.
type Texts struct {
	Request  string `json:"request,omitempty"`
	Response string `json:"response,omitempty"`
	Output   string `json:"output,omitempty"`
	Package  string `json:"package,omitempty"`
	Code     string `json:"code,omitempty"`
}

// Details is what may leave.
type Details struct {
	Description string    `json:"description,omitempty"`
	Advice      string    `json:"advice,omitempty"`
	Location    *Location `json:"location,omitempty"`
	Evidence    *Texts    `json:"evidence,omitempty"`

	LeftOut []LeftOut `json:"-"`
	// Suspicious names the texts that give orders.
	Suspicious []string `json:"-"`
}

// Service builds the details.
type Service struct {
	store aievidence.Store
}

// NewService builds the service.
func NewService(store aievidence.Store) *Service { return &Service{store: store} }

// Read returns the parts of f that were asked for. The caller has checked that
// the person may read f and that its details may leave.
func (s *Service) Read(_ context.Context, _ *vulnerability.Finding, _ []Part) (Details, error) {
	return Details{}, nil
}
