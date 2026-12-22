package controller

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// AssistantConversationPurger deletes expired assistant conversations
// (assistant.ConversationService).
type AssistantConversationPurger interface {
	Purge(ctx context.Context) (int64, error)
}

// AssistantRetentionController applies the assistant's conversation
// retention: a conversation goes once its organization's retention has
// passed since its last message (docs/architecture/ai-assistant.md).
type AssistantRetentionController struct {
	purger   AssistantConversationPurger
	interval time.Duration
	logger   *logger.Logger
}

// NewAssistantRetentionController creates the controller (hourly).
func NewAssistantRetentionController(p AssistantConversationPurger, log *logger.Logger) *AssistantRetentionController {
	if log == nil {
		log = logger.NewNop()
	}
	return &AssistantRetentionController{purger: p, interval: time.Hour, logger: log}
}

// Name returns the controller name.
func (c *AssistantRetentionController) Name() string { return "assistant-retention" }

// Exclusive: the sweep deletes rows of every tenant; with several API
// replicas exactly one runs it each tick.
func (c *AssistantRetentionController) Exclusive() bool { return true }

// Interval returns the reconciliation interval.
func (c *AssistantRetentionController) Interval() time.Duration { return c.interval }

// Reconcile deletes expired conversations.
func (c *AssistantRetentionController) Reconcile(ctx context.Context) (int, error) {
	if c.purger == nil {
		return 0, nil
	}
	n, err := c.purger.Purge(ctx)
	if err != nil {
		c.logger.Error("assistant retention failed", "error", err)
		return int(n), err
	}
	if n > 0 {
		c.logger.Info("assistant conversations purged", "count", n)
	}
	return int(n), nil
}
