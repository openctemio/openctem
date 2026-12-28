package controller

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// ProxyPoolReachNotifier tells people about proxy pools in use that nobody
// said where they lead (proxypool.Service.NotifyUnanswered).
type ProxyPoolReachNotifier interface {
	NotifyUnanswered(ctx context.Context, limit int) (int, error)
}

// ProxyPoolReachNoticeController sends that notice once for each pool.
type ProxyPoolReachNoticeController struct {
	service  ProxyPoolReachNotifier
	interval time.Duration
	batch    int
	logger   *logger.Logger
}

// NewProxyPoolReachNoticeController creates the controller.
func NewProxyPoolReachNoticeController(service ProxyPoolReachNotifier, interval time.Duration, batch int, log *logger.Logger) *ProxyPoolReachNoticeController {
	return &ProxyPoolReachNoticeController{service: service, interval: interval, batch: batch, logger: log}
}

// Name returns the controller name.
func (c *ProxyPoolReachNoticeController) Name() string { return "proxy-pool-reach-notice" }

// Interval returns the reconciliation interval.
func (c *ProxyPoolReachNoticeController) Interval() time.Duration { return c.interval }

// Reconcile sends the notices that are due.
func (c *ProxyPoolReachNoticeController) Reconcile(ctx context.Context) (int, error) {
	n, err := c.service.NotifyUnanswered(ctx, c.batch)
	if err != nil {
		c.logger.Error("proxy pool notice sweep failed", "error", err)
	}
	return n, err
}
