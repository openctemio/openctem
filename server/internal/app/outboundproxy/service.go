// Package outboundproxy is the platform console setting "Outbound
// connections": how the platform's own outbound requests leave the server,
// directly or through an operator proxy, per destination class.
//
// The setting can route every organization's integration traffic, so only a
// platform administrator holding the network permission changes it, with a
// fresh step-up and a reason; every change is audited critical (secrets
// recorded as changed or not, never their value) and told to every
// administrator. The proxy passwords are encrypted with APP_ENCRYPTION_KEY
// in one value (credentials_encrypted, covered by cmd/rekey) and never read
// back. The guard (pkg/httpsec) reads the routes from an atomic snapshot:
// the replica that saves applies them at once, the others within
// RefreshInterval. Until a value is saved, or after "use server settings",
// the routes of the server environment apply.
//
// Design: docs/architecture/outbound-requests.md, "Outbound proxy".
package outboundproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/openctemio/openctem/server/internal/app/consolesetting"
	"github.com/openctemio/openctem/server/internal/safego"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/admin"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/httpsec"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// SettingKey is the platform_settings key.
const SettingKey = "network.outbound"

// ActionChanged is the admin audit action of a change.
const ActionChanged = "platform.outbound_connections_changed"

// Path is the console route of a change (audit).
const Path = "/api/v1/admin/settings/outbound-connections"

// RefreshInterval is how often every replica reloads the setting.
const RefreshInterval = consolesetting.CacheTTL

// Modes of the stored setting.
const (
	// ModeEnvironment: the routes of the server environment apply.
	ModeEnvironment = "environment"
	// ModeConsole: the stored routes apply.
	ModeConsole = "console"
)

// Errors.
var (
	ErrNoActor     = errors.New("an outbound connections change needs an administrator")
	ErrInvalid     = errors.New("invalid outbound connections setting")
	ErrBadMode     = errors.New("mode must be environment or console")
	ErrBadClass    = errors.New("unknown destination type")
	ErrNoEncryptor = errors.New("a proxy password needs APP_ENCRYPTION_KEY")
)

// InvalidError wraps a refused setting with the reason the console shows.
type InvalidError struct{ Reason string }

func (e *InvalidError) Error() string { return "invalid outbound connections setting: " + e.Reason }
func (e *InvalidError) Unwrap() error { return ErrInvalid }

type storedProxy struct {
	ID       string `json:"id"`
	URL      string `json:"url"`
	Username string `json:"username,omitempty"`
}

// stored is the JSON kept in platform_settings. CredentialsEncrypted holds
// the proxies' passwords (a JSON object id -> password), encrypted.
type stored struct {
	Mode                 string            `json:"mode,omitempty"`
	Proxies              []storedProxy     `json:"proxies,omitempty"`
	Default              string            `json:"default,omitempty"`
	Routes               map[string]string `json:"routes,omitempty"`
	NoProxy              []string          `json:"no_proxy,omitempty"`
	ProxyLookup          []string          `json:"proxy_lookup,omitempty"`
	CABundle             string            `json:"ca_bundle,omitempty"`
	CredentialsEncrypted string            `json:"credentials_encrypted,omitempty"`
}

// ProxyInput is one proxy of a change.
type ProxyInput struct {
	ID       string
	URL      string
	Username string
	// Password: a new password; empty keeps the stored one of the same ID
	// (unless ClearPassword).
	Password      string //nolint:gosec // G117: write-only input
	ClearPassword bool
}

// Input is a change.
type Input struct {
	Mode        string
	Proxies     []ProxyInput
	Default     string
	Routes      map[string]string
	NoProxy     []string
	ProxyLookup []string
	CABundle    string
}

// ProxyView is a proxy as the console shows it.
type ProxyView struct {
	ID          string
	URL         string
	Username    string
	PasswordSet bool
	// DecidesByName: on this server the proxy refused an address and accepted
	// the name, and is asked by name.
	DecidesByName bool
}

// ClassView is one destination class.
type ClassView struct {
	Class httpsec.Class
	// Route: the stored choice (default, direct or a proxy ID).
	Route string
	// InForce is the proxy (scheme://host:port) this server uses now, ""
	// for direct.
	InForce       string
	KnownServices []string
	ProbeURL      string
	Status        httpsec.ClassStatus
}

// View is the setting as the console shows it.
type View struct {
	Mode string
	// InForceSource: environment, console or none.
	InForceSource string
	Proxies       []ProxyView
	Default       string
	NoProxy       []string
	ProxyLookup   []string
	CABundle      string
	CACerts       []httpsec.CACertInfo
	Classes       []ClassView
	// Environment are the proxies of the server environment (read only).
	Environment map[string]string
	// EnvironmentWarnings are the ignored entries of the server's NO_PROXY,
	// empty when the console setting is in force.
	EnvironmentWarnings []httpsec.EnvWarning
	// StoredInvalid: the stored value no longer passes the checks; the
	// environment's routes apply.
	StoredInvalid bool
	Meta          consolesetting.Meta
}

// Service reads, changes, tests and applies the setting.
type Service struct {
	store     *consolesetting.Store[stored]
	encryptor crypto.Encryptor
	recorder  *consolesetting.Recorder
	log       *logger.Logger
	apply     func(*httpsec.Routes)
	probe     func(ctx context.Context, r *httpsec.Routes, c httpsec.Class, platform bool, url string) (httpsec.ProbeResult, error)

	// envWarnings reads what was ignored in the server environment.
	envWarnings func() []httpsec.EnvWarning

	applyMu    sync.Mutex
	generation uint64
	invalid    bool
	// applied is the stored value last applied (JSON): an unchanged value
	// is not compiled again, so pooled connections survive a refresh.
	applied string
}

func storedKey(st stored) string {
	raw, _ := json.Marshal(st)
	return string(raw)
}

// NewService creates the service.
func NewService(repo platformsetting.Repository, encryptor crypto.Encryptor, recorder *consolesetting.Recorder, log *logger.Logger) *Service {
	if log == nil {
		log = logger.NewNop()
	}
	return &Service{store: consolesetting.NewStore[stored](repo, SettingKey), encryptor: encryptor, recorder: recorder,
		log: log.With("component", "outbound_connections"), apply: httpsec.SetRoutes, probe: httpsec.ProbeRoute,
		envWarnings: httpsec.EnvironmentWarnings}
}

// SetApplier replaces the guard hook (tests).
func (s *Service) SetApplier(f func(*httpsec.Routes)) { s.apply = f }

// SetEnvironmentWarnings replaces the reading of the environment (tests).
func (s *Service) SetEnvironmentWarnings(f func() []httpsec.EnvWarning) { s.envWarnings = f }

// SetProber replaces the connection test (tests).
func (s *Service) SetProber(f func(context.Context, *httpsec.Routes, httpsec.Class, bool, string) (httpsec.ProbeResult, error)) {
	s.probe = f
}

func (s *Service) passwords(st stored) (map[string]string, error) {
	out := map[string]string{}
	if st.CredentialsEncrypted == "" {
		return out, nil
	}
	if s.encryptor == nil {
		return nil, ErrNoEncryptor
	}
	plain, err := s.encryptor.DecryptString(st.CredentialsEncrypted)
	if err != nil {
		return nil, errors.New("the stored proxy passwords do not decrypt (was APP_ENCRYPTION_KEY rotated without rekey?)")
	}
	if err := json.Unmarshal([]byte(plain), &out); err != nil {
		return nil, errors.New("the stored proxy passwords do not decode")
	}
	return out, nil
}

// settings builds the httpsec input of a stored value.
func settings(st stored, pw map[string]string) httpsec.RouteSettings {
	rs := httpsec.RouteSettings{Default: st.Default, NoProxy: st.NoProxy, ProxyLookup: st.ProxyLookup,
		CABundle: []byte(st.CABundle), Source: httpsec.RouteSourceConsole, Routes: map[httpsec.Class]string{}}
	for _, p := range st.Proxies {
		rs.Proxies = append(rs.Proxies, httpsec.RouteProxy{ID: p.ID, URL: p.URL, Username: p.Username, Password: pw[p.ID]})
	}
	for c, v := range st.Routes {
		rs.Routes[httpsec.Class(c)] = v
	}
	return rs
}

// compile checks a stored value and builds its routes (nil for the
// environment mode).
func (s *Service) compile(st stored) (*httpsec.Routes, error) {
	if st.Mode != ModeConsole {
		return nil, nil
	}
	pw, err := s.passwords(st)
	if err != nil {
		return nil, err
	}
	r, err := httpsec.CompileRoutes(settings(st, pw))
	if err != nil {
		return nil, &InvalidError{Reason: err.Error()}
	}
	return r, nil
}

// Get returns the setting.
func (s *Service) Get(ctx context.Context) (View, error) {
	st, m, err := s.store.Fresh(ctx)
	if err != nil {
		return View{}, err
	}
	return s.view(st, m), nil
}

func (s *Service) view(st stored, m consolesetting.Meta) View {
	mode := st.Mode
	if mode == "" {
		mode = ModeEnvironment
	}
	inForce := httpsec.CurrentRoutes()
	pwSet := map[string]bool{}
	if pw, err := s.passwords(st); err == nil {
		for id, p := range pw {
			pwSet[id] = p != ""
		}
	}
	v := View{Mode: mode, InForceSource: inForce.Source(), Default: st.Default, NoProxy: nonNil(st.NoProxy),
		ProxyLookup: nonNil(st.ProxyLookup), CABundle: st.CABundle, Environment: httpsec.EnvironmentRoutes().ProxyAddresses(),
		Proxies: make([]ProxyView, 0, len(st.Proxies)), Meta: m}
	s.applyMu.Lock()
	v.StoredInvalid = s.invalid
	s.applyMu.Unlock()
	if mode != ModeConsole || v.StoredInvalid {
		v.EnvironmentWarnings = s.envWarnings()
	}
	for _, p := range st.Proxies {
		v.Proxies = append(v.Proxies, ProxyView{ID: p.ID, URL: p.URL, Username: p.Username, PasswordSet: pwSet[p.ID],
			DecidesByName: inForce.Source() == httpsec.RouteSourceConsole && inForce.DecidesByName(p.ID)})
	}
	if st.CABundle != "" {
		if _, infos, err := httpsec.ParseCABundle([]byte(st.CABundle)); err == nil {
			v.CACerts = infos
		}
	}
	status := map[httpsec.Class]httpsec.ClassStatus{}
	for _, cs := range httpsec.EgressStatus() {
		status[cs.Class] = cs
	}
	inForceByClass := map[httpsec.Class]string{}
	if inForce != nil {
		for _, rv := range inForce.Views() {
			inForceByClass[rv.Class] = rv.Proxy
		}
	}
	for _, c := range httpsec.Classes() {
		route := st.Routes[string(c)]
		if route == "" {
			route = httpsec.RouteDefault
		}
		v.Classes = append(v.Classes, ClassView{Class: c, Route: route, InForce: inForceByClass[c],
			KnownServices: httpsec.KnownServices(c), ProbeURL: httpsec.DefaultProbeURL(c), Status: status[c]})
	}
	return v
}

func nonNil(in []string) []string {
	if in == nil {
		return []string{}
	}
	return in
}

// next builds the stored value of a change; passwords of unchanged proxies
// are kept.
func (s *Service) next(prev stored, in Input) (stored, map[string]bool, error) {
	if in.Mode != ModeEnvironment && in.Mode != ModeConsole {
		return stored{}, nil, ErrBadMode
	}
	prevPW, err := s.passwords(prev)
	if err != nil {
		// A broken stored password must still be replaceable.
		prevPW = map[string]string{}
	}
	st := stored{Mode: in.Mode, Default: strings.TrimSpace(in.Default), Routes: map[string]string{},
		NoProxy: trimList(in.NoProxy), ProxyLookup: trimList(in.ProxyLookup), CABundle: strings.TrimSpace(in.CABundle)}
	if st.CABundle != "" {
		st.CABundle += "\n"
	}
	for c, v := range in.Routes {
		if !httpsec.Class(c).Valid() {
			return stored{}, nil, ErrBadClass
		}
		v = strings.TrimSpace(v)
		if v != "" && v != httpsec.RouteDefault {
			st.Routes[c] = v
		}
	}
	if i := slices.IndexFunc(st.NoProxy, httpsec.IsAddressDashRange); i >= 0 {
		return stored{}, nil, &InvalidError{Reason: fmt.Sprintf("reach directly: %q is not an address or a range such as 10.0.0.0/24", st.NoProxy[i])}
	}
	pw := map[string]string{}
	changed := map[string]bool{}
	for _, p := range in.Proxies {
		id := strings.TrimSpace(p.ID)
		st.Proxies = append(st.Proxies, storedProxy{ID: id, URL: strings.TrimSpace(p.URL), Username: strings.TrimSpace(p.Username)})
		switch {
		case p.ClearPassword:
			changed[id] = prevPW[id] != ""
		case p.Password != "":
			pw[id] = p.Password
			changed[id] = p.Password != prevPW[id]
		default:
			if old := prevPW[id]; old != "" {
				pw[id] = old
			}
		}
	}
	for id, old := range prevPW {
		if _, kept := pw[id]; !kept && old != "" && !slices.ContainsFunc(st.Proxies, func(p storedProxy) bool { return p.ID == id }) {
			changed[id] = true // the proxy was removed
		}
	}
	if len(pw) > 0 {
		if s.encryptor == nil {
			return stored{}, nil, ErrNoEncryptor
		}
		raw, _ := json.Marshal(pw)
		enc, err := s.encryptor.EncryptString(string(raw))
		if err != nil {
			return stored{}, nil, fmt.Errorf("encrypt proxy passwords: %w", err)
		}
		st.CredentialsEncrypted = enc
	}
	// Checked whatever the mode, so a saved draft is always usable.
	if _, err := httpsec.CompileRoutes(settings(st, pw)); err != nil {
		return stored{}, nil, &InvalidError{Reason: err.Error()}
	}
	return st, changed, nil
}

func trimList(in []string) []string {
	out := make([]string, 0, len(in))
	for _, e := range in {
		if e = strings.TrimSpace(e); e != "" {
			out = append(out, e)
		}
	}
	return out
}

// Update stores and applies a change. The caller checked the administrator's
// permission and the fresh step-up. expectedVersion is the version read (0:
// nothing stored).
func (s *Service) Update(ctx context.Context, actor *admin.AdminUser, in Input, reason string, expectedVersion int, ip, userAgent string) (View, error) {
	if actor == nil {
		return View{}, ErrNoActor
	}
	reason, err := consolesetting.CheckReason(reason)
	if err != nil {
		return View{}, err
	}
	prev, _, err := s.store.Fresh(ctx)
	if err != nil {
		prev = stored{}
	}
	next, pwChanged, err := s.next(prev, in)
	if err != nil {
		return View{}, err
	}
	routes, err := s.compile(next)
	if err != nil {
		return View{}, err
	}
	s.applyMu.Lock()
	m, err := s.store.Put(ctx, next, expectedVersion, actor.ID())
	if err != nil {
		s.applyMu.Unlock()
		return View{}, err
	}
	s.generation++
	s.invalid = false
	s.applied = storedKey(next)
	s.apply(routes)
	s.applyMu.Unlock()
	s.recorder.Record(ctx, actor, consolesetting.Change{
		Action: ActionChanged, Key: SettingKey, Title: "Outbound connections",
		Method: "PUT", Path: Path, Reason: reason, Critical: true, Notify: true,
		Details: map[string]any{"previous": auditDetails(prev, nil), "next": auditDetails(next, pwChanged)},
	}, ip, userAgent)
	return s.view(next, m), nil
}

// auditDetails describes a stored value for the audit row: never a password,
// the CA bundle by subject and fingerprint only.
func auditDetails(st stored, pwChanged map[string]bool) map[string]any {
	mode := st.Mode
	if mode == "" {
		mode = ModeEnvironment
	}
	proxies := make([]map[string]any, 0, len(st.Proxies))
	for _, p := range st.Proxies {
		e := map[string]any{"id": p.ID, "url": p.URL, "username_set": p.Username != ""}
		if pwChanged != nil {
			e["password_changed"] = pwChanged[p.ID]
		}
		proxies = append(proxies, e)
	}
	d := map[string]any{"mode": mode, "proxies": proxies, "default": st.Default, "routes": st.Routes,
		"no_proxy": nonNil(st.NoProxy), "proxy_lookup": nonNil(st.ProxyLookup)}
	if st.CABundle != "" {
		if _, infos, err := httpsec.ParseCABundle([]byte(st.CABundle)); err == nil {
			d["ca_certificates"] = infos
		}
	}
	return d
}

// TestInput is a connection test.
type TestInput struct {
	Class httpsec.Class
	// URL is the https address to try; empty: the class's default.
	URL string
	// Draft, when set, is tested instead of the saved setting. An empty
	// password reuses the stored one only when the proxy's address is the
	// saved one (draftWithoutMovedPasswords).
	Draft *Input
}

// Test tries one destination of a class through the route the class would
// take, under the draft or the routes in force.
func (s *Service) Test(ctx context.Context, in TestInput) (httpsec.ProbeResult, error) {
	if !in.Class.Valid() {
		return httpsec.ProbeResult{}, ErrBadClass
	}
	routes := httpsec.CurrentRoutes()
	if in.Draft != nil {
		prev, _, err := s.store.Fresh(ctx)
		if err != nil {
			prev = stored{}
		}
		next, _, err := s.next(prev, draftWithoutMovedPasswords(prev, *in.Draft))
		if err != nil {
			return httpsec.ProbeResult{}, err
		}
		routes, err = s.compile(next)
		if err != nil {
			return httpsec.ProbeResult{}, err
		}
		if next.Mode == ModeEnvironment {
			routes = httpsec.EnvironmentRoutes()
		}
	}
	url := strings.TrimSpace(in.URL)
	platform := in.Class == httpsec.ClassPublicData
	if url == "" {
		url = httpsec.DefaultProbeURL(in.Class)
	}
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	return s.probe(pctx, routes, in.Class, platform, url)
}

// draftWithoutMovedPasswords drops the saved password of every draft proxy
// whose address (scheme, host, port) differs from the saved proxy of the
// same ID. A test runs without step-up, so a saved password is only ever
// sent to the proxy it was saved for, never to an address a draft names.
func draftWithoutMovedPasswords(prev stored, in Input) Input {
	saved := make(map[string]string, len(prev.Proxies))
	for _, p := range prev.Proxies {
		saved[p.ID] = proxyEndpoint(p.URL)
	}
	out := in
	out.Proxies = make([]ProxyInput, len(in.Proxies))
	for i, p := range in.Proxies {
		if p.Password == "" && !p.ClearPassword {
			if ep, ok := saved[strings.TrimSpace(p.ID)]; !ok || ep == "" || ep != proxyEndpoint(p.URL) {
				p.ClearPassword = true
			}
		}
		out.Proxies[i] = p
	}
	return out
}

// proxyEndpoint is scheme://host:port of a proxy address with the default
// port filled in; "" when it does not parse.
func proxyEndpoint(raw string) string {
	u, err := httpsec.ParseProxyURL(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	port := u.Port()
	if port == "" {
		port = map[string]string{"http": "80", "https": "443", "socks5": "1080"}[u.Scheme]
	}
	return u.Scheme + "://" + net.JoinHostPort(strings.ToLower(u.Hostname()), port)
}

// Refresh reloads the stored setting into the guard. A stored value that no
// longer passes the checks falls back to the environment's routes (fail
// closed to the operator's bootstrap value, never to a half-read table); an
// unreadable store keeps the routes in force.
func (s *Service) Refresh(ctx context.Context) error {
	s.applyMu.Lock()
	gen := s.generation
	s.applyMu.Unlock()
	st, _, err := s.store.Fresh(ctx)
	if err != nil {
		return err
	}
	key := storedKey(st)
	s.applyMu.Lock()
	same := key == s.applied
	s.applyMu.Unlock()
	if same {
		return nil
	}
	routes, cerr := s.compile(st)
	s.applyMu.Lock()
	defer s.applyMu.Unlock()
	if s.generation != gen {
		return nil
	}
	s.applied = key
	if cerr != nil {
		if !s.invalid {
			s.log.Error("stored outbound connections are invalid; the server environment's routes apply", "error", logger.SanitizeError(cerr))
		}
		s.invalid = true
		s.apply(nil)
		return nil
	}
	s.invalid = false
	s.apply(routes)
	return nil
}

// Start applies the stored setting now and then every RefreshInterval until
// ctx ends.
func (s *Service) Start(ctx context.Context) {
	s.refreshOnce(ctx)
	safego.Go(s.log, "outbound-connections:refresh-loop", func() {
		t := time.NewTicker(RefreshInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				// A panic in one tick must not end the refresh.
				_ = safego.Run(s.log, "outbound-connections:refresh", func() { s.refreshOnce(ctx) })
			}
		}
	})
}

func (s *Service) refreshOnce(ctx context.Context) {
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := s.Refresh(rctx); err != nil && ctx.Err() == nil {
		s.log.Warn("outbound connections refresh failed; keeping the routes in force", "error", logger.SanitizeError(err))
	}
}
