package controller

import (
	"context"
	"time"

	"github.com/openctemio/openctem/server/pkg/logger"
)

// workEmailBatch is how many people one run e-mails; the rest waits a minute.
const workEmailBatch = 200

// WorkEmailSender sends the e-mails that are due (*workmail.Service).
type WorkEmailSender interface {
	Run(ctx context.Context, limit int) (int, error)
}

// WorkEmailController sends e-mail about people's own work every minute; the
// sender keeps the limits per person, also with several workers.
type WorkEmailController struct {
	sender WorkEmailSender
	logger *logger.Logger
}

// NewWorkEmailController creates the controller.
func NewWorkEmailController(sender WorkEmailSender, log *logger.Logger) *WorkEmailController {
	if log == nil {
		log = logger.NewNop()
	}
	return &WorkEmailController{sender: sender, logger: log}
}

// Name implements Controller.
func (c *WorkEmailController) Name() string { return "work-email" }

// Interval implements Controller.
func (c *WorkEmailController) Interval() time.Duration { return time.Minute }

// Reconcile implements Controller.
func (c *WorkEmailController) Reconcile(ctx context.Context) (int, error) {
	n, err := c.sender.Run(ctx, workEmailBatch)
	if n > 0 {
		c.logger.Info("work e-mails sent", "count", n)
	}
	return n, err
}
