package handler

// What an outside application or key gets in place of the people around an
// asset or a finding (docs/specs/mcp-missing-facts.md R3, R3a). The console,
// the REST API and the built-in assistant do not pass through here.

import (
	"context"
	"maps"
	"slices"
	"strings"

	"github.com/openctemio/openctem/server/internal/app/finding"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
)

// ownerPropertyKeys are the free properties of an asset that say who owns it
// or whom to call, compared without case.
var ownerPropertyKeys = []string{
	"owner", "owners", "owner_ref", "owner_name", "owner_email", "contact", "contacts", "contact_name", "contact_email", "responsible",
}

// overviewWithoutPeople is the asset's overview without its owner reference.
func overviewWithoutPeople(o AssetResponse) AssetResponse {
	o.OwnerRef = ""
	o.PrimaryOwner = nil
	o.Properties = maps.Clone(o.Properties) // the asset's own map stays whole
	maps.DeleteFunc(o.Properties, func(k string, _ any) bool {
		return slices.Contains(ownerPropertyKeys, strings.ToLower(k))
	})
	return o
}

// mcpAssetChange is a change without the person who made it and, for the
// owner reference, without the people it names. Its fields stand in for the
// embedded ones of the same name.
type mcpAssetChange struct {
	AssetTimelineEventResponse
	ActorID        *string              `json:"actor_id,omitempty"`
	Source         mcpAssetChangeSource `json:"source"`
	OldValue       *string              `json:"old_value,omitempty"`
	NewValue       *string              `json:"new_value,omitempty"`
	ValuesWithheld bool                 `json:"values_withheld,omitempty"`
}

type mcpAssetChangeSource struct {
	Kind string `json:"kind"`
	Name string `json:"name,omitempty"`
	Run  string `json:"run,omitempty"`
}

type mcpAssetChanges struct {
	Items      []mcpAssetChange `json:"items"`
	NextCursor string           `json:"next_cursor"`
}

func changesWithoutPeople(p AssetTimelineResponse) mcpAssetChanges {
	out := mcpAssetChanges{Items: make([]mcpAssetChange, 0, len(p.Items)), NextCursor: p.NextCursor}
	for _, e := range p.Items {
		c := mcpAssetChange{AssetTimelineEventResponse: e, Source: mcpAssetChangeSource{Kind: e.Source.Kind}}
		if e.Source.Kind != string(assetdom.SourceKindManual) {
			c.Source.Name, c.Source.Run = e.Source.Name, e.Source.Run
		}
		if e.Attribute == string(assetdom.AttrOwnerRef) {
			c.ValuesWithheld = true
			c.Added, c.Removed = nil, nil
		} else {
			c.OldValue, c.NewValue = &e.OldValue, &e.NewValue
		}
		out.Items = append(out.Items, c)
	}
	return out
}

// priorityFor is the explanation as the caller may read it: an outside
// application or key learns that and when a person set the class, not who and
// not the reason they wrote.
func priorityFor(ctx context.Context, e finding.PriorityExplanation) finding.PriorityExplanation {
	if !middleware.IsDelegatedCredential(ctx) {
		return e
	}
	e = platformPriority(e)
	if e.Override != nil {
		e.Override = &finding.PriorityOverride{At: e.Override.At}
	}
	return e
}
