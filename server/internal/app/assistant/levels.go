package assistant

import (
	"context"

	"github.com/openctemio/openctem/server/internal/app/aipolicy"
	assistantdom "github.com/openctemio/openctem/server/pkg/domain/assistant"
)

// The level of data in a conversation. Each answer keeps the most sensitive class
// it could be written from. What goes back to the model with the next question
// follows the class in force then: after an administrator lowered it, or the
// organization went to another model that gets less, the earlier part stays
// readable for the person and is not sent.

// levelOf is the class of data an answer could be written from. One that does not
// say, from before it was kept, counts as the highest.
func levelOf(m *assistantdom.Message) aipolicy.Class {
	c, err := aipolicy.ParseClass(string(m.DataClass))
	if err != nil {
		return aipolicy.ClassRestricted
	}
	return c
}

// cutAt is the last answer written from data above limit (-1 = none). It and
// everything before it is not sent. Only complete answers count: no other ever
// goes back to the model. An answer that is hidden from the person counts like any
// other, so where the cut is says nothing about what the person cannot open.
func cutAt(msgs []Message, limit aipolicy.Class) int {
	for i := len(msgs) - 1; i >= 0; i-- {
		m := &msgs[i]
		if m.Role == assistantdom.RoleAssistant && m.Status == assistantdom.StatusComplete && !m.level.AtMost(limit) {
			return i
		}
	}
	return -1
}

// limitNow is the class of data a question asked now may send. false: it cannot
// be told, because the assistant is off or has no model, and nothing is sent.
func (s *Service) limitNow(ctx context.Context, tenantID string) (aipolicy.Class, bool) {
	set, err := s.d.Settings.Assistant(ctx, tenantID)
	if err != nil || !set.Enabled {
		return "", false
	}
	_, conn, err := s.d.Providers.AssistantProvider(ctx, tenantID)
	if err != nil {
		return "", false
	}
	return ceiling(set, conn), true
}
