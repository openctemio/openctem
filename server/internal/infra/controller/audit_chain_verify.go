package controller

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/adminnotice"
	"github.com/openctemio/openctem/server/internal/app/audit"
	"github.com/openctemio/openctem/server/internal/metrics"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	auditdom "github.com/openctemio/openctem/server/pkg/domain/audit"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	tenantdom "github.com/openctemio/openctem/server/pkg/domain/tenant"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// chainVerifier is the minimum surface AuditChainVerifyController
// needs from the audit service. Declared locally so tests can mock
// without constructing the full AuditService (which needs a DB).
type chainVerifier interface {
	VerifyChain(ctx context.Context, tenantID shared.ID, limit int) (*audit.ChainVerifyResult, error)
}

// AuditChainVerifyControllerConfig configures AuditChainVerifyController.
type AuditChainVerifyControllerConfig struct {
	// Interval is how often to walk every active tenant's audit chain.
	// Default: 1 hour. A malicious insider has at most (Interval + the
	// duration of this run) before detection, so tune down if your
	// compliance regime demands tighter MTTD for tamper events.
	Interval time.Duration

	// PerTenantLimit caps the chain entries walked per tenant per run.
	// 0 (the default) walks the whole chain. The chain is read in keyset
	// pages, so memory does not grow with chain length; a positive cap
	// leaves every entry past it unverified, so only set one deliberately.
	PerTenantLimit int

	// Notifier tells the platform administrators about new breaks; nil: only
	// the log and the metric do.
	Notifier adminnotice.Deliverer
	// Settings keeps what they were told across restarts; nil: this process
	// only.
	Settings platformsetting.Repository
	// AdminChain is the administrators' own audit log; nil: not walked.
	AdminChain adminChainVerifier

	Logger *logger.Logger
}

// adminChainVerifier is the verification of the administrators' audit log
// (admin.AuditLogRepository).
type adminChainVerifier interface {
	VerifyChain(ctx context.Context) (*admin.AuditChainReport, error)
}

// AuditChainVerifyController periodically walks audit_log_chain for
// every active tenant and surfaces breaks. The audit hash chain
// (migration 000154) is tamper-evident — hashes of prior rows feed
// into each new row — but the guarantee is only useful if someone
// actually runs VerifyChain. An admin endpoint exists
// (GET /api/v1/audit-logs/verify, audit_handler.go) but that is a
// pull path; a malicious insider who deletes rows at 02:00 UTC can
// sit undetected until someone hits that endpoint.
//
// This controller closes the gap by running VerifyChain on a timer.
// On any break it:
//  1. Logs at ERROR level with the tenant, chain_position, and
//     reason so the SIEM can alert on the keyword "audit chain
//     break".
//  2. Exposes a metric via the Manager's metrics sink so alerting
//     systems can threshold on sustained drift.
//  3. Tells the platform administrators once (audit_chain_notice.go).
//
// The FK on audit_log_chain.audit_log_id → audit_logs.id is
// ON DELETE RESTRICT (see 000154_audit_hash_chain.up.sql), so DB-
// level deletion is already blocked. This controller handles the
// out-of-band tamper cases: direct UPDATE of audit_logs fields,
// TRUNCATE, restore-from-different-backup, etc.
type AuditChainVerifyController struct {
	audit   chainVerifier
	tenants tenantdom.Repository
	config  *AuditChainVerifyControllerConfig
	logger  *logger.Logger

	// alertedBreaks holds the identity of every break that was ERROR-alerted on
	// the previous run, so a break that persists (e.g. benign migration-era rows
	// awaiting an admin RebaselineChain, or a real tamper not yet remediated) is
	// paged ON ONCE, not re-paged every interval. A break that is new or has
	// changed identity is always alerted immediately. Reconcile runs serially per
	// controller (the Manager calls it one at a time), so no lock is needed.
	alertedBreaks map[string]struct{}

	told *adminnotice.Memory[toldBreaks]
}

// NewAuditChainVerifyController wires the controller.
// tenantRepo must expose ListActiveTenantIDs (verified at Reconcile
// time via a type assertion — we don't want a new domain method just
// to thread this through).
func NewAuditChainVerifyController(
	auditSvc *audit.AuditService,
	tenantRepo tenantdom.Repository,
	cfg *AuditChainVerifyControllerConfig,
) *AuditChainVerifyController {
	if cfg == nil {
		cfg = &AuditChainVerifyControllerConfig{}
	}
	if cfg.Interval == 0 {
		cfg.Interval = time.Hour
	}
	if cfg.Logger == nil {
		cfg.Logger = logger.NewNop()
	}
	log := cfg.Logger.With("controller", "audit-chain-verify")
	return &AuditChainVerifyController{
		audit:         auditSvc,
		tenants:       tenantRepo,
		config:        cfg,
		logger:        log,
		alertedBreaks: make(map[string]struct{}),
		told:          adminnotice.NewMemory[toldBreaks](cfg.Settings, AuditChainStateKey, log),
	}
}

// breakKey is the stable identity of a single break: same chain + audit_log +
// position + reason is "the same break". A change to any part (or a brand-new
// break) yields a new key and therefore a fresh alert.
func breakKey(chain string, b audit.ChainBreak) string {
	return fmt.Sprintf("%s|%s|%d|%s", chain, b.AuditLogID, b.ChainPosition, b.Reason)
}

// Exclusive: one replica walks the chains, so a break is told once.
func (c *AuditChainVerifyController) Exclusive() bool { return true }

// Name returns the controller name.
func (c *AuditChainVerifyController) Name() string {
	return "audit-chain-verify"
}

// Interval returns the reconciliation interval.
func (c *AuditChainVerifyController) Interval() time.Duration {
	return c.config.Interval
}

// Reconcile walks every active tenant's chain once and returns the
// total number of tenants processed. Breaks are surfaced via the
// logger; the return int is the "work unit" counter the controller
// Manager uses for rate / health telemetry, not the break count.
func (c *AuditChainVerifyController) Reconcile(ctx context.Context) (int, error) {
	metrics.AuditChainVerifyRunsTotal.Inc()

	tenantIDs, err := c.tenants.ListActiveTenantIDs(ctx)
	if err != nil {
		return 0, fmt.Errorf("list active tenants: %w", err)
	}

	// The system chain is not a tenant, so ListActiveTenantIDs will never
	// return it — and a chain nobody walks is not tamper-evident, it is just
	// stored hashes. It carries every authentication event, which is the part
	// of the trail an intruder has the most reason to edit, so it is walked
	// FIRST rather than appended at the end where a partial run (ctx deadline)
	// could skip it.
	tenantIDs = append([]shared.ID{auditdom.SystemChainTenantID}, tenantIDs...)

	walk := chainWalk{breaks: map[string][]audit.ChainBreak{}, verified: map[string]bool{}}
	if c.config.AdminChain != nil {
		walk.listed = append(walk.listed, adminChainID)
	}
	for _, tid := range tenantIDs {
		walk.listed = append(walk.listed, tid.String())
	}
	// Also after a partial run: what it found is not held back.
	defer func() { c.tell(ctx, walk) }()

	processed := 0
	totalBreaks := 0
	newBreaks := 0
	// current holds every break seen this run, so next run can tell a persisting
	// break (already alerted) from a fresh one.
	current := make(map[string]struct{})
	for _, chain := range walk.listed {
		if ctx.Err() != nil {
			// Partial run: keep the previous alert-dedup state intact (do NOT
			// commit `current`, which only covers the tenants walked so far) so
			// unwalked tenants' known breaks aren't re-alerted next run.
			return processed, ctx.Err()
		}

		breaks, err := c.verify(ctx, chain)
		if err != nil {
			c.logger.Error("audit chain verify call failed",
				"tenant_id", chain,
				"error", err,
			)
			for key := range c.alertedBreaks {
				if strings.HasPrefix(key, chain+"|") {
					current[key] = struct{}{}
				}
			}
			continue
		}
		processed++
		walk.verified[chain] = true
		if len(breaks) == 0 {
			continue
		}
		walk.breaks[chain] = breaks
		totalBreaks += len(breaks)
		newBreaks += c.logBreaks(chain, breaks, current)
	}
	// Commit the dedup state only after a complete walk.
	c.alertedBreaks = current

	switch {
	case newBreaks > 0:
		c.logger.Error("audit chain verification detected breaks this run",
			"tenants_processed", processed,
			"tenants_total", len(walk.listed),
			"total_breaks", totalBreaks,
			"new_breaks", newBreaks,
		)
	case totalBreaks > 0:
		// Breaks remain but all were alerted on a prior run — keep it visible
		// (dashboards/audit) without paging.
		c.logger.Warn("audit chain breaks still present (already alerted)",
			"tenants_processed", processed,
			"tenants_total", len(walk.listed),
			"total_breaks", totalBreaks,
		)
	default:
		c.logger.Debug("audit chain verification clean",
			"tenants_processed", processed,
			"tenants_total", len(walk.listed),
		)
	}
	return processed, nil
}

// verify walks one chain and lists its breaks.
func (c *AuditChainVerifyController) verify(ctx context.Context, chain string) ([]audit.ChainBreak, error) {
	if chain == adminChainID {
		rep, err := c.config.AdminChain.VerifyChain(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]audit.ChainBreak, 0, len(rep.Breaks))
		for _, b := range rep.Breaks {
			out = append(out, audit.ChainBreak{AuditLogID: b.ID, ChainPosition: b.Position, Reason: b.Reason})
		}
		return out, nil
	}
	id, err := shared.IDFromString(chain)
	if err != nil {
		return nil, err
	}
	res, err := c.audit.VerifyChain(ctx, id, c.config.PerTenantLimit)
	if err != nil || res.OK {
		return nil, err
	}
	return res.Breaks, nil
}

// logBreaks emits one structured log per break so SIEM alert rules can fire
// independently, and returns how many are new. The payload of the broken row
// is never logged: that content may be attacker-controlled.
func (c *AuditChainVerifyController) logBreaks(chain string, breaks []audit.ChainBreak, current map[string]struct{}) int {
	fresh := 0
	for _, b := range breaks {
		key := breakKey(chain, b)
		current[key] = struct{}{}
		metrics.AuditChainBreaksTotal.WithLabelValues(b.Reason).Inc()

		if _, alreadyAlerted := c.alertedBreaks[key]; alreadyAlerted {
			// Known, still-unremediated break: logged without the `alert`
			// keyword so the SIEM does not page again for a condition it has
			// already been told about (avoids drowning a genuine new tamper
			// alert in repeats of a benign migration-era break).
			c.logger.Warn("audit chain break still present",
				"tenant_id", chain,
				"audit_log_id", b.AuditLogID,
				"chain_position", b.ChainPosition,
				"reason", b.Reason,
			)
			continue
		}

		fresh++
		c.logger.Error("audit chain break detected",
			"tenant_id", chain,
			"audit_log_id", b.AuditLogID,
			"chain_position", b.ChainPosition,
			"reason", b.Reason,
			// Alerting hint: SIEM rules should match on this keyword +
			// ERROR level to page on-call.
			"alert", "audit_chain_break",
		)
	}
	return fresh
}
