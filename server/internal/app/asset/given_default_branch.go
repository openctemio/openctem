package asset

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"unicode"

	assetdom "github.com/openctemio/openctem/server/pkg/domain/asset"
	branchdom "github.com/openctemio/openctem/server/pkg/domain/branch"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// DefaultBranchFromCodeHost says that a default branch sent with a
// repository is what the code host reports. Left out, the name is the
// caller's own choice. It can only make a name weaker: the code host's never
// replaces one a person chose.
const DefaultBranchFromCodeHost = "code_host"

// DefaultBranchChange is a default branch that moved.
type DefaultBranchChange struct {
	Previous string // "" when there was none
	Name     string
	CodeHost bool // the code host named it, not the caller
}

// SetBranchRepository wires the branches, so a default branch sent with a
// repository becomes its default branch.
func (s *AssetService) SetBranchRepository(repo branchdom.Repository) { s.branchRepo = repo }

func checkGivenDefault(name, source string) error {
	if source != "" && source != DefaultBranchFromCodeHost {
		return fmt.Errorf("%w: default_branch_source can only be %q; leave it out when you chose the branch yourself",
			shared.ErrValidation, DefaultBranchFromCodeHost)
	}
	if strings.ContainsFunc(name, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }) {
		return fmt.Errorf("%w: default_branch is not a branch name", shared.ErrValidation)
	}
	return nil
}

// useGivenDefault makes the named branch the default branch of a stored
// repository, creating its row when there is none, and puts the name of the
// default branch it has now on repoExt (saving that is the caller's). A name
// from the code host is kept beside the default branch, so the repository page
// can ask when they differ; it never replaces a person's choice, and neither does any
// name while a repository is added again (adding): an add is no edit. The
// change is nil when the default branch stays the same.
func (s *AssetService) useGivenDefault(ctx context.Context, repoExt *assetdom.RepositoryExtension, name, source string, adding bool) (*DefaultBranchChange, error) {
	if name == "" {
		return nil, nil
	}
	if s.branchRepo == nil {
		repoExt.SetDefaultBranch(name)
		return nil, nil
	}
	id, fromHost := repoExt.AssetID(), source == DefaultBranchFromCodeHost
	if fromHost {
		if err := s.branchRepo.RecordHostDefault(ctx, id, name); err != nil {
			return nil, err
		}
	}
	before, err := s.defaultBranchOf(ctx, id)
	if err != nil {
		return nil, err
	}
	if before == nil || before.DefaultSource() != branchdom.DefaultSourceAdmin || (!fromHost && !adding) {
		b, err := s.branchNamed(ctx, id, name)
		if err != nil {
			return nil, err
		}
		if fromHost {
			_, err = s.branchRepo.ReplaceDefaultBranch(ctx, id, b.ID(), branchdom.DefaultSourceProvider)
		} else {
			err = s.branchRepo.SetDefaultBranch(ctx, id, b.ID(), branchdom.DefaultSourceAdmin)
		}
		if err != nil {
			return nil, fmt.Errorf("set the default branch: %w", err)
		}
	}
	after, err := s.defaultBranchOf(ctx, id)
	if err != nil || after == nil {
		return nil, err
	}
	repoExt.SetDefaultBranch(after.Name())
	change := &DefaultBranchChange{Name: after.Name(), CodeHost: fromHost}
	if before != nil {
		change.Previous = before.Name()
	}
	if change.Previous == change.Name {
		return nil, nil
	}
	return change, nil
}

// saveGivenDefault is useGivenDefault for an add request; it saves the name.
func (s *AssetService) saveGivenDefault(ctx context.Context, repoExt *assetdom.RepositoryExtension, input CreateRepositoryAssetInput, exists bool) (*DefaultBranchChange, error) {
	shown := repoExt.DefaultBranch()
	moved, err := s.useGivenDefault(ctx, repoExt, input.DefaultBranch, input.DefaultBranchSource, exists)
	if err != nil {
		return nil, err
	}
	if repoExt.DefaultBranch() != shown {
		if err := s.repoExtRepo.Update(ctx, repoExt); err != nil {
			return nil, fmt.Errorf("failed to update repository extension: %w", err)
		}
	}
	return moved, nil
}

// defaultBranchOf is the repository's default branch, nil without one.
func (s *AssetService) defaultBranchOf(ctx context.Context, repositoryID shared.ID) (*branchdom.Branch, error) {
	b, err := s.branchRepo.GetDefaultBranch(ctx, repositoryID)
	if errors.Is(err, shared.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read the default branch: %w", err)
	}
	return b, nil
}

func (s *AssetService) branchNamed(ctx context.Context, repositoryID shared.ID, name string) (*branchdom.Branch, error) {
	b, err := s.branchRepo.GetByName(ctx, repositoryID, name)
	if err == nil {
		return b, nil
	}
	if !errors.Is(err, shared.ErrNotFound) {
		return nil, fmt.Errorf("read branch: %w", err)
	}
	if b, err = branchdom.NewBranch(repositoryID, name, branchdom.DetectBranchType(name, nil, nil)); err != nil {
		return nil, err
	}
	if cerr := s.branchRepo.Create(ctx, b); cerr != nil {
		// Created concurrently: read it back.
		if b, err = s.branchRepo.GetByName(ctx, repositoryID, name); err != nil {
			return nil, fmt.Errorf("create branch: %w", cerr)
		}
	}
	return b, nil
}

// sameRepository says whether an add request names the stored repository
// itself: the same id at the same host, or the same full path unless the hosts
// differ. An id alone says nothing: every kind of code host can be
// self-hosted, and two servers number their repositories alike. Only then
// does the request's default branch count for it.
func sameRepository(a *assetdom.Asset, ext *assetdom.RepositoryExtension, input CreateRepositoryAssetInput) bool {
	host := hostOf(input.CloneURL, input.WebURL)
	stored, storedHost := []string{a.Name(), a.ExternalID()}, ""
	if ext != nil {
		stored, storedHost = append(stored, ext.FullName()), hostOf(ext.CloneURL(), ext.WebURL())
	}
	if host != "" && storedHost != "" && !strings.EqualFold(host, storedHost) {
		return false
	}
	sameHost := host != "" && storedHost != "" // equal, see above
	if sameHost && input.ExternalID != "" && a.ExternalID() == input.ExternalID && a.Provider() == assetdom.ParseProvider(input.Provider) {
		return true
	}
	for _, name := range stored {
		if strings.EqualFold(name, input.FullName) || (host != "" && strings.EqualFold(name, host+"/"+input.FullName)) {
			return true
		}
	}
	return false
}

func hostOf(addresses ...string) string {
	for _, address := range addresses {
		if u, err := url.Parse(address); err == nil && u.Host != "" {
			return u.Host
		}
	}
	return ""
}
