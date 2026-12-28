// Package adminnotice delivers a message to the platform administrators and
// says whether anything accepted it, and remembers across restarts what was
// already told.
package adminnotice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// ErrNoChannel means that no channel is set up, so the message went nowhere.
var ErrNoChannel = errors.New("no channel to the administrators is set up")

// Deliverer sends a message and waits for the outcome. Nil means that a
// channel accepted it. ErrNoChannel means that there is none.
type Deliverer interface {
	DeliverAdmins(ctx context.Context, subject, htmlBody string) error
}

// Channels delivers through every channel. One that accepts is enough.
type Channels []Deliverer

// DeliverAdmins implements Deliverer.
func (c Channels) DeliverAdmins(ctx context.Context, subject, htmlBody string) error {
	accepted := false
	var failed []error
	for _, d := range c {
		switch err := d.DeliverAdmins(ctx, subject, htmlBody); {
		case err == nil:
			accepted = true
		case !errors.Is(err, ErrNoChannel):
			failed = append(failed, err)
		}
	}
	switch {
	case accepted:
		return nil
	case len(failed) > 0:
		return errors.Join(failed...)
	}
	return ErrNoChannel
}

// saveTimeout bounds the write of the memory, which also happens when the
// run itself was out of time.
const saveTimeout = 10 * time.Second

// Memory is what a watch already told, kept in one platform setting (at most
// 8 KB). While the setting cannot be read or written it works from this
// process's own copy. Not safe for concurrent use.
type Memory[T any] struct {
	store   *consolesetting.Store[T]
	log     *logger.Logger
	val     T
	raw     []byte
	version int
	// unsaved: val is newer than the stored value.
	unsaved bool
}

// NewMemory creates the memory under key. repo may be nil (this process
// only).
func NewMemory[T any](repo platformsetting.Repository, key string, log *logger.Logger) *Memory[T] {
	m := &Memory[T]{log: log}
	if repo != nil {
		m.store = consolesetting.NewStore[T](repo, key)
	}
	return m
}

// Load returns the stored value, or this process's copy when that is newer
// or the store does not answer.
func (m *Memory[T]) Load(ctx context.Context) T {
	if m.store == nil {
		return m.val
	}
	v, meta, err := m.store.Fresh(ctx)
	if err != nil {
		m.log.Warn("sent alerts could not be read; using this process's copy", "key", m.store.Key(), "error", err)
		return m.val
	}
	if m.unsaved && meta.Version == m.version {
		return m.val
	}
	m.val, m.version, m.unsaved = v, meta.Version, false
	m.raw, _ = json.Marshal(v)
	return v
}

// Save keeps v. It writes only when v differs from the stored value.
func (m *Memory[T]) Save(ctx context.Context, v T) {
	m.val = v
	if m.store == nil {
		return
	}
	raw, err := json.Marshal(v)
	if err != nil {
		m.log.Error("sent alerts could not be encoded", "key", m.store.Key(), "error", err)
		return
	}
	if !m.unsaved && bytes.Equal(raw, m.raw) {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), saveTimeout)
	defer cancel()
	meta, err := m.store.Put(ctx, v, m.version, shared.ID{})
	if err != nil {
		// Another replica wrote meanwhile: its value is read next time.
		m.unsaved = !errors.Is(err, platformsetting.ErrVersionConflict)
		m.log.Warn("sent alerts could not be stored; a restart may repeat them", "key", m.store.Key(), "error", err)
		return
	}
	m.raw, m.version, m.unsaved = raw, meta.Version, false
}
