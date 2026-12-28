package server

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/internal/app/adminapproval"
	"github.com/openctemio/openctem/server/internal/app/adminnotice"
	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/internal/app/deploymentregion"
	"github.com/openctemio/openctem/server/internal/app/platformai"
	"github.com/openctemio/openctem/server/internal/app/platformalert"
	"github.com/openctemio/openctem/server/internal/app/platformcaptcha"
	"github.com/openctemio/openctem/server/internal/app/platformsociallogin"
	"github.com/openctemio/openctem/server/internal/app/scopenames"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	scopedom "github.com/openctemio/openctem/server/pkg/domain/scope"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// initConsoleSettings builds the settings that moved from the environment
// into the console (RFC-079). The environment values stay as the lock
// (CAPTCHA keys, region, AI keys) or the default (storage quota).
func (s *Services) initConsoleSettings(cfg *config.Config, repos *Repositories, log *logger.Logger) {
	s.SettingRecorder = consolesetting.NewRecorder(repos.AdminAuditLog, nil, cfg.Brand.DisplayName(), log)
	if repos.PlatformSetting == nil {
		return
	}
	s.PlatformCaptcha = platformcaptcha.NewService(repos.PlatformSetting, s.Encryptor, s.SettingRecorder,
		cfg.Auth.CaptchaTurnstileSiteKey, cfg.Auth.CaptchaTurnstileSecret, log)
	s.PlatformSocialLogin = platformsociallogin.NewService(repos.PlatformSetting, s.Encryptor, s.SettingRecorder, cfg.OAuth, log)
	s.DeploymentRegion = deploymentregion.NewService(repos.PlatformSetting, repos.Tenant, s.SettingRecorder, cfg.App.Region, log)
	s.PlatformAlert = platformalert.NewService(repos.PlatformSetting, s.Encryptor, s.SettingRecorder, log)
	s.PlatformAI = platformai.NewService(repos.PlatformSetting, s.Encryptor, s.SettingRecorder,
		cfg.AITriage.IsConfigured(), cfg.AITriage.PlatformProvider, cfg.AITriage.PlatformModel, log)
	s.PlatformAI.SetEnvParallel(cfg.AITriage.PlatformMaxParallel)
	// New organizations get the deployment's region, fixed for their life.
	region := s.DeploymentRegion
	repos.Tenant.SetRegionSource(region.Region)
}

// platformAITester is the console's connection test.
func platformAITester(f *llm.Factory) platformai.Tester {
	return func(ctx context.Context, p platformai.Platform) (platformai.TestAnswer, error) {
		got, err := llm.Check(ctx, f.BuildPlatformProvider, p)
		return platformai.TestAnswer{JSONRefused: got.FormatRefused, UsageMissing: got.UsageEstimated,
			Models: got.Models, Model: got.Model, ChooseModel: got.ChooseModel, ListDenied: got.ListDenied, Window: got.Window, Format: got.Format}, err
	}
}

// adminNotifier tells every administrator: e-mail, and the alert webhook
// when one is on. Nil parts are skipped.
type adminNotifier []consolesetting.Notifier

func (n adminNotifier) NotifyAdmins(ctx context.Context, subject, body string) error {
	var first error
	for _, x := range n {
		if x == nil {
			continue
		}
		if err := x.NotifyAdmins(ctx, subject, body); err != nil && first == nil {
			first = err
		}
	}
	return first
}

// adminChannel is one way to reach the administrators: in the background, or
// waiting for the outcome.
type adminChannel interface {
	consolesetting.Notifier
	adminnotice.Deliverer
}

func adminChannels(cfg *config.Config, repos *Repositories, svc *Services, log *logger.Logger) []adminChannel {
	var out []adminChannel
	if repos.Admin != nil && svc.Email != nil {
		out = append(out, systemMailer{admins: repos.Admin, email: svc.Email, appName: cfg.Brand.DisplayName(), log: log})
	}
	if svc.PlatformAlert != nil {
		out = append(out, svc.PlatformAlert)
	}
	return out
}

// newAdminNotifier builds the notifier of console setting changes and other
// notices: it returns at once and delivers in the background.
func newAdminNotifier(cfg *config.Config, repos *Repositories, svc *Services, log *logger.Logger) consolesetting.Notifier {
	channels := adminChannels(cfg, repos, svc, log)
	out := make(adminNotifier, 0, len(channels))
	for _, c := range channels {
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// newAdminDeliverer reaches the administrators the same way and waits for the
// outcome, for the watches that must know whether an alert got through.
func newAdminDeliverer(cfg *config.Config, repos *Repositories, svc *Services, log *logger.Logger) adminnotice.Deliverer {
	channels := adminChannels(cfg, repos, svc, log)
	out := make(adminnotice.Channels, 0, len(channels))
	for _, c := range channels {
		out = append(out, c)
	}
	return out
}

// settingsRepo is the platform settings store as an interface that is nil
// when there is none.
func settingsRepo(repos *Repositories) platformsetting.Repository {
	if repos.PlatformSetting == nil {
		return nil
	}
	return repos.PlatformSetting
}

// adminChain is the administrators' own audit log for the hourly
// verification; nil when there is none.
func adminChain(repos *Repositories) admin.AuditLogRepository {
	if repos.AdminAuditLog == nil {
		return nil
	}
	return repos.AdminAuditLog
}

// newAdminPlatformSettingsHandler serves the moved settings; nil when the
// console settings store is not configured.
func newAdminPlatformSettingsHandler(repos *Repositories, svc *Services, approvals *adminapproval.Service, log *logger.Logger) *handler.AdminPlatformSettingsHandler {
	if repos.PlatformSetting == nil || repos.Admin == nil {
		return nil
	}
	h := handler.NewAdminPlatformSettingsHandler(repos.Admin, log).WithApprovals(approvals)
	h.Captcha, h.Region, h.StorageQuota, h.Alerts, h.AI =
		svc.PlatformCaptcha, svc.DeploymentRegion, svc.StorageQuota, svc.PlatformAlert, svc.PlatformAI
	if repos.Tenant != nil {
		h.Organizations = repos.Tenant
	}
	h.ScanIdentity = svc.ScanIdentity
	h.MFA = svc.PlatformMFA
	h.SocialLogin = svc.PlatformSocialLogin
	if svc.Signup != nil {
		h.Signup = svc.Signup
	}
	h.EmailRelay = svc.OrgRelay
	h.LeakedSecretStorage = svc.LeakedSecretPolicy
	h.SecondApproval = svc.SecondApproval
	h.ScopeNames = svc.ScopeNames
	h.PrivateDestinations = svc.PrivateDestinations
	h.OutboundProxy = svc.OutboundProxy
	h.VulnFeedSources = svc.VulnFeedSources
	h.FeedLimits = svc.FeedLimits
	return h
}

// initScopeNames builds the blocked target names policy (RFC-154) and makes
// it the platform's: every scope guardrails built afterwards reads it. Without
// the settings store the built-in rule stays on with no exceptions.
func (s *Services) initScopeNames(cfg *config.Config, repos *Repositories, deps *ServiceDeps, log *logger.Logger) {
	if repos.PlatformSetting == nil || deps.DB == nil || repos.Tenant == nil {
		return
	}
	policy := scopedom.NewNamePolicy()
	scopedom.SetPlatformNamePolicy(policy)
	var envNames []string
	for _, e := range cfg.Scope.DenyExtra {
		e = strings.TrimSpace(e)
		if _, err := netip.ParsePrefix(e); err == nil {
			continue
		}
		if _, err := netip.ParseAddr(e); err == nil || e == "" {
			continue
		}
		envNames = append(envNames, strings.ToLower(e))
	}
	s.ScopeNames = scopenames.NewService(repos.PlatformSetting,
		postgres.NewScopeNameExceptionRepository(&postgres.DB{DB: deps.DB}),
		tenantNames{repo: repos.Tenant}, s.SettingRecorder, policy, envNames, cfg.App.ManagedService, log)
	// An organization's own verified domain lifts the government rule for
	// that domain (research note 549 S25).
	s.ScopeNames.SetVerifiedDomains(postgres.NewVerifiedDomainRepository(&postgres.DB{DB: deps.DB}))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s.ScopeNames.Start(ctx)
}
