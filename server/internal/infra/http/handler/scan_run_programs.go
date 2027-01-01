package handler

// What a run recorded about its scope can name a private program, what it
// covers and what it excludes. It is read here as the scope views read it
// (RFC-065 §15.3).

import (
	"context"
	"encoding/json"

	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// runProgramAccess is which scope entries of a record the caller may read.
type runProgramAccess struct {
	readsScope     bool
	hidden, member map[string]bool
	wired          bool
}

// mayRead reports whether the caller may read what an entry of the program
// says ("" is the organization's own entry). Without scope:read only the
// entries of the caller's own programs are read; without the program check
// no program's entry is.
func (a runProgramAccess) mayRead(programID string) bool {
	if programID == "" {
		return a.readsScope
	}
	return a.wired && !a.hidden[programID] && (a.readsScope || a.member[programID])
}

func (h *ScanWorkflowHandler) programAccess(ctx context.Context, tenantID shared.ID) (runProgramAccess, error) {
	a := runProgramAccess{readsScope: middleware.HasPermission(ctx, permission.ScopeRead.String()),
		hidden: map[string]bool{}, member: map[string]bool{}, wired: h.programs != nil}
	if h.programs == nil {
		return a, nil
	}
	actor, _ := shared.IDFromString(middleware.GetUserID(ctx))
	hidden, err := h.programs.HiddenProgramIDs(ctx, tenantID, actor)
	if err != nil {
		return a, err
	}
	for _, id := range hidden {
		a.hidden[id.String()] = true
	}
	member, err := h.programs.MemberProgramIDs(ctx, tenantID, actor)
	if err != nil {
		return a, err
	}
	for _, id := range member {
		a.member[id.String()] = true
	}
	return a, nil
}

// snapshotReadable reports whether the caller may read a stored snapshot. It
// is answered whole or not at all: its hash is of the whole body.
func (a runProgramAccess) snapshotReadable(body []byte) (bool, error) {
	var snap scopedom.Snapshot
	if err := json.Unmarshal(body, &snap); err != nil {
		return false, err
	}
	for _, e := range snap.Entries {
		if !a.mayRead(e.ProgramID) {
			return false, nil
		}
	}
	for _, p := range snap.Programs {
		if !a.mayRead(p.ID) {
			return false, nil
		}
	}
	return true, nil
}
