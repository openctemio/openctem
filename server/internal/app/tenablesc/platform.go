package tenablesc

// "This platform": a Tenable.sc integration whose connector is the one the
// installation runs itself (placement platform, package bundledconnector).
// The organization enters the Tenable.sc address, an optional CA, the
// allow-lists and the API keys in the console; the keys are stored
// encrypted and reach only the installation's designated connector, sealed
// per job (contract secretref connector_key); the address, the CA and the
// allow-lists travel in each signed job (payload member "endpoint"). It is
// offered only while the installation has a single organization.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	"github.com/openctemio/contract/secretref"

	"github.com/openctemio/openctem/server/internal/app/bundledconnector"
	"github.com/openctemio/openctem/server/pkg/domain/command"
	"github.com/openctemio/openctem/server/pkg/domain/integration"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Operations a platform placement allows (the connector's names).
const (
	operationSync = "sync"
	operationScan = "scan"
)

// EndpointPayload is the member "endpoint" of a platform placement's job.
type EndpointPayload struct {
	URL              string   `json:"url"`
	CAPEM            string   `json:"ca_pem,omitempty"`
	Operations       []string `json:"operations"`
	Repositories     []int    `json:"repositories"`
	ScanPolicies     []int    `json:"scan_policies,omitempty"`
	ScanRepositories []int    `json:"scan_repositories,omitempty"`
	ScanZones        []int    `json:"scan_zones,omitempty"`
}

// BundledConnector is the installation's own connector
// (*bundledconnector.Service).
type BundledConnector interface {
	Sensor(ctx context.Context, tenantID shared.ID) (*sensordom.Sensor, error)
	IsBundled(ctx context.Context, tenantID, sensorID shared.ID) bool
}

// Decrypter opens stored integration credentials (the integration
// service's encryptor).
type Decrypter interface {
	DecryptString(ciphertext string) (string, error)
}

// SetBundledConnector wires "This platform". Without it a platform
// placement is refused.
func (s *Service) SetBundledConnector(b BundledConnector, d Decrypter) {
	s.bundled, s.decrypter = b, d
}

// unavailable maps the bundled connector's refusal to the API error.
func unavailable(err error) error {
	var un *bundledconnector.ErrUnavailable
	if errors.As(err, &un) {
		return un.DomainError()
	}
	return err
}

// connectorSensor is the sensor that runs cc's connector: the
// organization's own (sensor placement) or the installation's designated
// connector (platform placement), active and running the connector now.
func (s *Service) connectorSensor(ctx context.Context, tenantID shared.ID, cc ConnectorConfig) (*sensordom.Sensor, error) {
	if cc.Platform() {
		if s.bundled == nil {
			return nil, (&bundledconnector.ErrUnavailable{Reason: bundledconnector.ReasonNotInstalled}).DomainError()
		}
		sn, err := s.bundled.Sensor(ctx, tenantID)
		if err != nil {
			return nil, unavailable(err)
		}
		return sn, nil
	}
	sn, err := s.sensors.GetByTenantAndID(ctx, tenantID, cc.SensorID)
	if err != nil {
		if errors.Is(err, shared.ErrNotFound) {
			return nil, invalid("sensor_id names no sensor of this organization")
		}
		return nil, err
	}
	if sn.IsShared() || sn.TenantID == nil || *sn.TenantID != tenantID {
		return nil, ErrPlatformSensor
	}
	if !SensorRunsConnector(sn) {
		return nil, ErrSensorUnavailable
	}
	return sn, nil
}

// endpointOf is the signed endpoint of a platform placement's job (nil for
// a sensor placement).
func endpointOf(intg *integration.Integration, cc ConnectorConfig) *EndpointPayload {
	if !cc.Platform() {
		return nil
	}
	ops := []string{operationSync}
	if cc.AllowScans {
		ops = append(ops, operationScan)
	}
	return &EndpointPayload{URL: intg.BaseURL(), CAPEM: cc.CAPEM, Operations: ops, Repositories: cc.Repositories,
		ScanPolicies: cc.ScanPolicies, ScanRepositories: cc.ScanRepositories, ScanZones: cc.ScanZones}
}

// instanceOf is the payload's instance: the name in the organization's
// connector config, none on this platform.
func instanceOf(cc ConnectorConfig) string {
	if cc.Platform() {
		return ""
	}
	return cc.Instance
}

// validatePlatform checks a platform placement when it is saved: "This
// platform" must be available to the organization. A connector that is
// installed and designated but not running now may still be saved (the
// sync says so); every other refusal stops the save.
func (s *Service) validatePlatform(ctx context.Context, tenantID shared.ID) error {
	if s.bundled == nil {
		return (&bundledconnector.ErrUnavailable{Reason: bundledconnector.ReasonNotInstalled}).DomainError()
	}
	_, err := s.bundled.Sensor(ctx, tenantID)
	var un *bundledconnector.ErrUnavailable
	if errors.As(err, &un) && un.Reason == bundledconnector.ReasonOffline {
		return nil
	}
	return unavailable(err)
}

// ValidatePlatformPlacement checks the address and, when given, the API
// keys of a Tenable.sc integration placed on this platform, and that the
// organization may use "This platform". baseURL is the integration's
// address; credentials is the new value (nil: unchanged).
func (s *Service) ValidatePlatformPlacement(ctx context.Context, tenantID shared.ID, baseURL string, credentials *string) error {
	if err := ValidateEndpointURL(baseURL); err != nil {
		return err
	}
	if credentials != nil {
		if _, err := secretref.DecodeConnectorKey(json.RawMessage(*credentials)); err != nil {
			return invalid(`the API keys must be {"access_key": "...", "secret_key": "..."} as Tenable.sc shows them`)
		}
	}
	return s.validatePlatform(ctx, tenantID)
}

// ValidateEndpointURL checks the Tenable.sc address an organization entered:
// https, a host, no user, query or fragment. A private address is allowed
// (Tenable.sc is internal); a literal loopback, link-local, metadata,
// multicast or unspecified address is not. The connector checks again what
// the name resolves to, and refuses the installation's own ranges.
func ValidateEndpointURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return invalid("base_url must be https://host[:port] of the Tenable.sc, with no user, query or fragment")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && blockedEndpointIP(ip) {
		return invalid("base_url is a loopback, link-local, metadata, multicast or unspecified address")
	}
	return nil
}

// ConnectorKeyFor answers the claim and the fetch of a job's connector key:
// the integration id of cmd when cmd is a connector job of an integration
// placed on this platform and sensorID is the installation's designated
// connector of cmd's organization (single organization). ok is false
// otherwise; no other sensor ever gets the ref or the value.
func (s *Service) ConnectorKeyFor(ctx context.Context, cmd *command.Command, sensorID shared.ID) (string, bool) {
	if s == nil || s.bundled == nil || cmd == nil {
		return "", false
	}
	if cmd.Type != command.CommandTypeConnectorSync && cmd.Type != command.CommandTypeConnectorScan {
		return "", false
	}
	var p struct {
		IntegrationID string           `json:"integration_id"`
		Endpoint      *json.RawMessage `json:"endpoint"`
	}
	if json.Unmarshal(cmd.Payload, &p) != nil || p.Endpoint == nil {
		return "", false
	}
	id, err := shared.IDFromString(p.IntegrationID)
	if err != nil {
		return "", false
	}
	intg, err := s.integrations.GetByTenantAndID(ctx, cmd.TenantID, id)
	if err != nil {
		return "", false
	}
	cc, err := ParseConnectorConfig(intg)
	if err != nil || !cc.Platform() || !s.bundled.IsBundled(ctx, cmd.TenantID, sensorID) {
		return "", false
	}
	return id.String(), true
}

// ConnectorKeyValue is the stored API key pair of integrationID in
// tenantID, re-checked as ConnectorKeyFor does, as a connector_key value.
// The reason says why there is none (a secretref.Missing* reason).
func (s *Service) ConnectorKeyValue(ctx context.Context, cmd *command.Command, sensorID shared.ID, integrationID string) (json.RawMessage, string) {
	id, ok := s.ConnectorKeyFor(ctx, cmd, sensorID)
	if !ok || id != integrationID || s.decrypter == nil {
		return nil, secretref.MissingNotTrusted
	}
	iid, _ := shared.IDFromString(id)
	intg, err := s.integrations.GetByTenantAndID(ctx, cmd.TenantID, iid)
	if err != nil || intg.CredentialsEncrypted() == "" {
		return nil, secretref.MissingNotSet
	}
	if intg.Status() == integration.StatusDisabled {
		return nil, secretref.MissingDisabled
	}
	plain, err := s.decrypter.DecryptString(intg.CredentialsEncrypted())
	if err != nil {
		return nil, secretref.MissingUndecryptable
	}
	raw := json.RawMessage(plain)
	if _, err := secretref.DecodeConnectorKey(raw); err != nil {
		clear(raw)
		return nil, secretref.MissingNotSet
	}
	return raw, ""
}

// platformScanAllowed checks a scan against what the organization allowed
// for an integration placed on this platform (the connector checks again).
// Rotation needs an administrator key, which this placement never has.
func platformScanAllowed(cc ConnectorConfig, sc ScanConfig) error {
	switch {
	case !cc.AllowScans:
		return invalid("scans are not allowed on this integration: allow them and list the scan policies and repositories")
	case sc.rotation:
		return invalid("license rotation needs an administrator key on a connector of your own; it is not offered on this platform")
	case !slices.Contains(cc.ScanPolicies, sc.PolicyID):
		return invalid(fmt.Sprintf("Tenable.sc policy %d is not in the integration's scan policies", sc.PolicyID))
	case !slices.Contains(cc.ScanRepositories, sc.RepositoryID):
		return invalid(fmt.Sprintf("Tenable.sc repository %d is not in the integration's scan repositories", sc.RepositoryID))
	case sc.ZoneID != 0 && !slices.Contains(cc.ScanZones, sc.ZoneID):
		return invalid(fmt.Sprintf("Tenable.sc zone %d is not in the integration's scan zones", sc.ZoneID))
	}
	return nil
}

// cgnat is the shared address space (RFC 6598): never a Tenable.sc address.
var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// blockedEndpointIP: loopback, link-local (cloud metadata included),
// multicast, unspecified or CGNAT. Private addresses are allowed.
func blockedEndpointIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || cgnat.Contains(ip)
}
