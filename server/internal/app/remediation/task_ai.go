package remediation

// What an AI application needs beside the task routes: who an owner named in
// words is, which findings are in a task already, and the findings of a group.

import (
	"context"
	"errors"
	"slices"
	"strings"

	remediationdom "github.com/openctemio/openctem/server/pkg/domain/remediation"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/domain/vulnerability"
)

const maxOwnerName = 100

// FindOwners returns the members and teams of the organization whose name
// matches q, without saying what each may see.
func (s *TaskService) FindOwners(ctx context.Context, tenantID shared.ID, q string) ([]OwnerCandidate, error) {
	if s.ownerAccess == nil {
		return nil, errors.New("owner access is not configured")
	}
	q = strings.TrimSpace(q)
	if r := []rune(q); len(r) > maxOwnerName {
		q = string(r[:maxOwnerName])
	}
	users, err := s.ownerAccess.SearchOwnerUsers(ctx, tenantID, q, ownerCandidateLimit, false)
	if err != nil {
		return nil, err
	}
	// A name stored as an address is not searched by its parts, but the whole
	// of it still finds the person.
	if strings.Contains(q, "@") {
		named, err := s.ownerAccess.OwnerUsersByName(ctx, tenantID, q, ownerCandidateLimit)
		if err != nil {
			return nil, err
		}
		for _, u := range named {
			if !slices.ContainsFunc(users, func(o remediationdom.OwnerUser) bool { return o.ID == u.ID }) {
				users = append(users, u)
			}
		}
	}
	groups, err := s.ownerAccess.SearchOwnerGroups(ctx, tenantID, q, ownerCandidateLimit)
	if err != nil {
		return nil, err
	}
	out := make([]OwnerCandidate, 0, len(users)+len(groups))
	for _, u := range users {
		out = append(out, OwnerCandidate{ID: u.ID, Name: vulnerability.ShownPersonName(u.Name)})
	}
	for _, g := range groups {
		out = append(out, OwnerCandidate{Team: true, ID: g.ID, Name: g.Name})
	}
	return out, nil
}

// Holder is the task a finding is a primary member of.
type Holder struct {
	TaskID shared.ID
	// Task is nil when the caller may not read it.
	Task *remediationdom.Task
}

// Holders returns, for the findings that are in a task, that task. The caller
// has checked that the findings are theirs to see.
func (s *TaskService) Holders(ctx context.Context, tenantID shared.ID, findingIDs []shared.ID) (map[shared.ID]Holder, error) {
	out := map[shared.ID]Holder{}
	if len(findingIDs) == 0 {
		return out, nil
	}
	tasks, err := s.repo.ActivePrimaryTasks(ctx, tenantID, findingIDs)
	if err != nil {
		return nil, err
	}
	seen := map[shared.ID]*remediationdom.Task{}
	for findingID, taskID := range tasks {
		t, ok := seen[taskID]
		if !ok {
			t, err = s.GetTask(ctx, tenantID, taskID)
			switch {
			case errors.Is(err, shared.ErrNotFound):
				t = nil
			case err != nil:
				return nil, err
			}
			seen[taskID] = t
		}
		out[findingID] = Holder{TaskID: taskID, Task: t}
	}
	return out, nil
}

// CheckOwner answers what naming this owner for these findings would be
// refused with, without writing. A nil taskID is a task that does not exist
// yet; with one, the open findings the task holds count too.
func (s *TaskService) CheckOwner(ctx context.Context, tenantID shared.ID, user, group, taskID *shared.ID, findingIDs []shared.ID) error {
	if err := s.checkOwner(ctx, tenantID, user, group); err != nil {
		return err
	}
	_, err := s.checkOwnerAccess(ctx, tenantID, ownerAccessCheck{
		user: user, group: group,
		refs: func() ([]remediationdom.OwnerFindingRef, error) {
			var refs []remediationdom.OwnerFindingRef
			if taskID != nil {
				held, err := s.ownerAccess.TaskOpenPrimaryRefs(ctx, tenantID, *taskID)
				if err != nil {
					return nil, err
				}
				refs = held
			}
			if len(findingIDs) == 0 {
				return refs, nil
			}
			added, err := s.ownerAccess.OpenFindingRefs(ctx, tenantID, findingIDs)
			return append(refs, added...), err
		},
	})
	return err
}
