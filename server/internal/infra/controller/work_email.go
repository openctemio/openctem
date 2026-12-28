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
	name   string
	sender WorkEmailSender
	logger *logger.Logger
}

// NewWorkEmailController creates the controller.
func NewWorkEmailController(sender WorkEmailSender, log *logger.Logger) *WorkEmailController {
	if log == nil {
		log = logger.NewNop()
	}
	return &WorkEmailController{name: "work-email", sender: sender, logger: log}
}

// NewAICheckEmailController e-mails the people of AI checks on the same beat; it
// has a name of its own, so neither holds up the other.
func NewAICheckEmailController(sender WorkEmailSender, log *logger.Logger) *WorkEmailController {
	c := NewWorkEmailController(sender, log)
	c.name = "ai-check-email"
	return c
}

// Name implements Controller.
func (c *WorkEmailController) Name() string { return c.name }

// Interval implements Controller.
func (c *WorkEmailController) Interval() time.Duration { return time.Minute }

// Reconcile implements Controller.
func (c *WorkEmailController) Reconcile(ctx context.Context) (int, error) {
	n, err := c.sender.Run(ctx, workEmailBatch)
	if n > 0 {
		c.logger.Info("e-mails sent", "count", n)
	}
	return n, err
}
