package controller

import (
	"context"
	"time"
)

// ScanApprovalHoldSettler tells the owners of held organizations and closes
// the holds that ended (*scanpolicy.Service).
type ScanApprovalHoldSettler interface {
	HandleHolds(ctx context.Context) (int, error)
}

// ScanApprovalHoldController looks after the organizations whose own scan
// approval mode waits because the platform used to keep it off
// (docs/architecture/scan-approval.md). The hold itself ends by its stored
// time, also when this controller does not run.
type ScanApprovalHoldController struct {
	svc      ScanApprovalHoldSettler
	interval time.Duration
}

// NewScanApprovalHoldController creates the controller. interval 0 = 1 h.
func NewScanApprovalHoldController(svc ScanApprovalHoldSettler, interval time.Duration) *ScanApprovalHoldController {
	if interval <= 0 {
		interval = time.Hour
	}
	return &ScanApprovalHoldController{svc: svc, interval: interval}
}

// Name implements Controller.
func (c *ScanApprovalHoldController) Name() string { return "scan-approval-hold" }

// Exclusive: one API replica at a time (controller lease). Two replicas would tell every owner twice.
func (c *ScanApprovalHoldController) Exclusive() bool { return true }

// Interval implements Controller.
func (c *ScanApprovalHoldController) Interval() time.Duration { return c.interval }

// Reconcile implements Controller: the organizations told or released.
func (c *ScanApprovalHoldController) Reconcile(ctx context.Context) (int, error) {
	if c.svc == nil {
		return 0, nil
	}
	return c.svc.HandleHolds(ctx)
}
