package handler

import (
	"context"
	"errors"
	"fmt"
	"net/http"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/apierror"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vialabel"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ViaResponse is the label of a record an AI agent or an API key wrote:
// which one, and for whom (docs/architecture/via-label.md). The server sets
// it; no request field does.
type ViaResponse struct {
	// ID of the stored label; empty on a record older than labels.
	ID string `json:"id,omitempty"`
	// Kind: connected (an application a person connected), ai_agent or api_key.
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Publisher string `json:"publisher,omitempty"`
	// Verified: somebody other than the application vouches for who it is.
	// Absent when unknown (a record older than labels).
	Verified *bool `json:"verified,omitempty"`
	// Suggested: a person applied what the agent suggested.
	Suggested bool `json:"suggested,omitempty"`
	// Automatic: nobody gave an AI agent this work; person is then who
	// answered for it at the time.
	Automatic bool `json:"automatic,omitempty"`
	// Person the agent acted for, under the name of that time.
	Person *ViaPerson `json:"person,omitempty"`
	// FormerMember: that person's account no longer exists.
	FormerMember bool `json:"former_member,omitempty"`
}

// ViaPerson is the person an agent acted for.
type ViaPerson struct {
	ID   string `json:"id"`
	Name string `json:"name,omitempty"`
}

func toVia(v vialabel.View) *ViaResponse {
	out := &ViaResponse{ID: v.ID.String(), Kind: string(v.Kind), Name: v.Name, Publisher: v.Publisher,
		Verified: &v.Verified, Suggested: v.Suggested, Automatic: v.Automatic, FormerMember: v.FormerMember}
	if v.Person != nil {
		out.Person = &ViaPerson{ID: v.Person.ID.String(), Name: vulnerability.ShownPersonName(v.Person.Name)}
	}
	return out
}

// ownVia is the label of a record this request has just created: that of its
// own credential, nil for a person's session.
func ownVia(r *http.Request) *ViaResponse {
	l, ok := vialabel.From(r.Context())
	if !ok {
		return nil
	}
	out := &ViaResponse{Kind: string(l.Kind), Name: l.Name, Publisher: l.Publisher, Verified: &l.Verified, Suggested: l.Suggested}
	if l.PersonID != nil {
		out.Person = &ViaPerson{ID: l.PersonID.String()}
	}
	return out
}

// viaViewer is who reads the labels, from the authenticated principal.
func viaViewer(ctx context.Context) shared.FindingViewer {
	v := shared.FindingViewer{Admin: middleware.IsAdmin(ctx)}
	if id, err := shared.IDFromString(middleware.GetUserID(ctx)); err == nil {
		v.UserID = id
	}
	return v
}

// viaFilter reads the via query parameter. On a wrong value it writes the
// refusal and returns false.
func viaFilter(w http.ResponseWriter, r *http.Request) (string, bool) {
	v, err := vialabel.ParseFilter(r.URL.Query().Get("via"))
	if err != nil {
		apierror.BadRequest("via must be any or the id of a label").WriteJSON(w)
		return "", false
	}
	return v, true
}

// viasOf reads the labels of a page of records. An error must fail the
// request: a record shown without its label would pass for a person's.
func viasOf(ctx context.Context, r vialabel.Reader, tenantID string, record vialabel.Record, ids []shared.ID) (map[shared.ID]*ViaResponse, error) {
	if r == nil || len(ids) == 0 {
		return map[shared.ID]*ViaResponse{}, nil
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, err
	}
	labels, err := r.LabelsOf(ctx, tid, viaViewer(ctx), record, ids)
	if err != nil {
		return nil, err
	}
	out := make(map[shared.ID]*ViaResponse, len(labels))
	for id, v := range labels {
		out[id] = toVia(v)
	}
	return out, nil
}

// attachVias puts the label on each response of a page. On a failure it
// writes the refusal and returns false.
func attachVias[T any](w http.ResponseWriter, r *http.Request, log *logger.Logger, labels vialabel.Reader, tenantID string,
	record vialabel.Record, page []T, field func(*T) (id string, via **ViaResponse)) bool {
	ids := make([]shared.ID, 0, len(page))
	for i := range page {
		raw, _ := field(&page[i])
		id, err := shared.IDFromString(raw)
		if err != nil {
			writeLabelsUnavailable(w, log, err)
			return false
		}
		ids = append(ids, id)
	}
	vias, err := viasOf(r.Context(), labels, tenantID, record, ids)
	if err != nil {
		writeLabelsUnavailable(w, log, err)
		return false
	}
	for i := range page {
		_, via := field(&page[i])
		*via = vias[ids[i]]
	}
	return true
}

// errViaLabelsUnread marks a failed read of labels inside a stream.
var errViaLabelsUnread = errors.New("labels unavailable")

// aiAgentNames names, by finding, the AI agents that worked on it, as words
// for a file: the name, its publisher, and that nobody vouches for it.
func aiAgentNames(ctx context.Context, r vialabel.Reader, tenantID string, ids []shared.ID) (map[shared.ID][]string, error) {
	if r == nil {
		return map[shared.ID][]string{}, nil
	}
	tid, err := shared.IDFromString(tenantID)
	if err != nil {
		return nil, err
	}
	all, err := r.ContributorsOf(ctx, tid, viaViewer(ctx), ids)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errViaLabelsUnread, err)
	}
	out := make(map[shared.ID][]string, len(all))
	for id, list := range all {
		for _, c := range list {
			name := c.Name
			if c.Publisher != "" {
				name += " (" + c.Publisher + ")"
			}
			if !c.Verified {
				name += " (not verified)"
			}
			out[id] = append(out[id], name)
		}
	}
	return out, nil
}

// writeLabelsUnavailable answers a read whose labels cannot be loaded with an
// error that says so; the records are not shown without them.
func writeLabelsUnavailable(w http.ResponseWriter, log *logger.Logger, err error) {
	log.Error("failed to read agent labels", "error", logger.SanitizeError(err))
	apierror.FromCode(apierror.CodeViaLabelsUnavailable).WriteJSON(w)
}

// legacyActivityVia is the label of a timeline entry written before labels
// existed, from what the entry recorded then; nil when it names no agent.
func legacyActivityVia(a *vulnerability.FindingActivity) *ViaResponse {
	meta := a.SourceMetadata()
	if ai, ok := meta["ai"].(map[string]any); ok {
		if name, _ := ai["ai_agent_name"].(string); name != "" {
			return &ViaResponse{Kind: string(vialabel.KindAIAgent), Name: name}
		}
	}
	if a.Source() != vulnerability.SourceMCP {
		return nil
	}
	name, _ := meta["client_name"].(string)
	if name == "" {
		name = "AI application"
	}
	via := &ViaResponse{Kind: string(vialabel.KindConnected), Name: name}
	if id := a.ActorID(); id != nil {
		via.Person = &ViaPerson{ID: id.String(), Name: vulnerability.ShownPersonName(a.ActorName())}
	}
	return via
}
