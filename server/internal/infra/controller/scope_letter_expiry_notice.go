package controller

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// ScopeLetterExpiryNotifier tells administrators about authorization letters
// that end soon (scope.LetterService.NotifyExpiring).
type ScopeLetterExpiryNotifier interface {
	NotifyExpiring(ctx context.Context, now time.Time, batch int) (int, error)
}

// ScopeLetterExpiryNoticeController sends the notices 30 and 7 days before a
// letter ends, each once.
type ScopeLetterExpiryNoticeController struct {
	service  ScopeLetterExpiryNotifier
	interval time.Duration
	batch    int
	logger   *logger.Logger
}

// NewScopeLetterExpiryNoticeController creates the controller.
func NewScopeLetterExpiryNoticeController(service ScopeLetterExpiryNotifier, interval time.Duration, batch int, log *logger.Logger) *ScopeLetterExpiryNoticeController {
	if interval <= 0 {
		interval = time.Hour
	}
	if batch <= 0 {
		batch = 200
	}
	if log == nil {
		log = logger.NewNop()
	}
	return &ScopeLetterExpiryNoticeController{service: service, interval: interval, batch: batch, logger: log}
}

// Name returns the controller name.
func (c *ScopeLetterExpiryNoticeController) Name() string { return "scope-letter-expiry-notice" }

// Exclusive: one API replica at a time (controller lease).
func (c *ScopeLetterExpiryNoticeController) Exclusive() bool { return true }

// Interval returns the reconciliation interval.
func (c *ScopeLetterExpiryNoticeController) Interval() time.Duration { return c.interval }

// Reconcile sends the notices that are due.
func (c *ScopeLetterExpiryNoticeController) Reconcile(ctx context.Context) (int, error) {
	if c.service == nil {
		return 0, nil
	}
	n, err := c.service.NotifyExpiring(ctx, time.Now().UTC(), c.batch)
	if err != nil {
		c.logger.Error("authorization letter expiry notice sweep failed", "error", err)
		return n, err
	}
	if n > 0 {
		c.logger.Info("told administrators about letters that end soon", "count", n)
	}
	return n, nil
}
