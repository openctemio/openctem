package mcpoauth

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/mcpoauth"
)

// Where the document of an application comes from when its publisher cannot be
// read (docs/specs/mcp-inside-a-network.md).
const (
	// maxStoredCopyAge is how long a document this server read serves again.
	maxStoredCopyAge = 90 * 24 * time.Hour
	// unreadWindow is how long a publisher that could not be read is not asked
	// again while a copy exists.
	unreadWindow = 5 * time.Minute
	// copyWait bounds the read when a copy exists; without one the person
	// waits cimdTimeout.
	copyWait = 2 * time.Second
	// maxUnread bounds the memory of unread publishers. Only applications with
	// a copy enter it.
	maxUnread = 1000
)

// resolvedClient is a client as an authorization request uses it.
type resolvedClient struct {
	client *mcpoauth.Client
	// pending: the document travels with the request and is stored when a
	// signed-in person approves it.
	pending  bool
	document mcpoauth.DocumentSource
}

// documentOf returns the document of a metadata-document client that has no
// fresh stored copy: what the publisher says now or, only when the publisher
// cannot be read, the more recent of the copy this server read and the copy
// that came with the release.
func (s *Service) documentOf(ctx context.Context, clientID string, stored *mcpoauth.Client) (*mcpoauth.Client, mcpoauth.DocumentSource, error) {
	now := s.now()
	if stored != nil && (stored.FetchedAt == nil || stored.ExpiresAt == nil || now.Sub(*stored.FetchedAt) > maxStoredCopyAge) {
		stored = nil // too old, or a shipped copy somebody approved
	}
	shipped := s.shipped[clientID]
	fetched, err := s.readDocument(ctx, clientID, stored != nil || shipped != nil)
	if err == nil {
		return fetched, mcpoauth.DocumentPublished, nil
	}
	insideAddress := errors.Is(err, errDocumentAddress)
	if !insideAddress && !errors.Is(err, errDocumentUnreachable) {
		return nil, "", err
	}
	if insideAddress {
		stored = nil
	}
	var use *mcpoauth.Client
	var source mcpoauth.DocumentSource
	switch {
	case shipped != nil && (stored == nil || !stored.FetchedAt.After(*shipped.FetchedAt)):
		use, source = shipped, mcpoauth.DocumentShipped
	case stored != nil:
		use, source = stored, mcpoauth.DocumentStored
	default:
		return nil, "", err
	}
	s.log.Info("mcp oauth: publisher not read, copy used", "client_id", oneLine(clientID),
		"document", string(source), "compared", use.FetchedAt.UTC().Format(time.DateOnly), "reason", oneLine(err.Error()))
	c := *use
	return &c, source, nil
}

// readDocument asks the publisher, once for everybody who waits for the same
// document. While a copy exists, a publisher that could not be read is not
// asked again for unreadWindow.
func (s *Service) readDocument(ctx context.Context, clientID string, haveCopy bool) (*mcpoauth.Client, error) {
	wait := cimdTimeout
	if haveCopy {
		wait = copyWait
	}
	v, err, _ := s.reads.Do(clientID, func() (any, error) {
		if haveCopy {
			if err := s.unread.recent(clientID, s.now()); err != nil {
				return nil, err
			}
		}
		// The first person's browser closing must not fail the others.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), wait)
		defer cancel()
		c, err := s.fetcher.Fetch(rctx, clientID)
		if haveCopy && (errors.Is(err, errDocumentUnreachable) || errors.Is(err, errDocumentAddress)) {
			s.unread.add(clientID, err, s.now())
		}
		return c, err
	})
	if err != nil {
		return nil, err
	}
	c := *v.(*mcpoauth.Client) // shared with the others who waited
	return &c, nil
}

// unreadPublishers remembers, in this process, publishers that could not be
// read and why.
type unreadPublishers struct {
	mu   sync.Mutex
	seen map[string]unreadPublisher
}

type unreadPublisher struct {
	at  time.Time
	err error
}

// recent returns why the document could not be read in the last unreadWindow.
func (u *unreadPublishers) recent(clientID string, now time.Time) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	if p, ok := u.seen[clientID]; ok && now.Sub(p.at) < unreadWindow {
		return p.err
	}
	return nil
}

// add remembers a failed read. A full table forgets what is old and then
// everything: the publishers are asked again.
func (u *unreadPublishers) add(clientID string, err error, now time.Time) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.seen) >= maxUnread {
		for id, p := range u.seen {
			if now.Sub(p.at) >= unreadWindow {
				delete(u.seen, id)
			}
		}
		if len(u.seen) >= maxUnread {
			clear(u.seen)
		}
	}
	if u.seen == nil {
		u.seen = map[string]unreadPublisher{}
	}
	u.seen[clientID] = unreadPublisher{at: now, err: err}
}
