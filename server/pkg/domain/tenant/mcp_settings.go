package tenant

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/aiact"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// MCP policy bounds (RFC-062 §8).
const (
	MaxMCPClientHosts  = 50
	MaxMCPRefreshDays  = 90
	maxMCPNoWork       = 500
	mcpHostMaxLen      = 253
	mcpSettingsDefault = "the platform default"
)

// mcpScopeRe is the shape of an MCP scope: "mcp:" and a word, or two words
// joined by a dot (mcp:read, mcp:findings.read). Which scopes exist is the MCP
// authorization server's catalog (pkg/domain/mcpoauth), checked where the
// policy is written; this package cannot import it (permission imports
// tenant).
var mcpScopeRe = regexp.MustCompile(`^mcp:[a-z]+(\.[a-z]+)?$`)

var mcpHostRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// MCPSettings is the organization's policy for AI applications that connect
// to the MCP server (RFC-062 §8). The zero value is the default: MCP on,
// only verified applications (registered by the organization or published
// on a host in ClientHosts or the platform list), every scope (write scopes
// included: each write still waits for the person's confirmation), oct_ keys
// accepted, refresh for up to 90 days. Stored as "disabled" flags so a
// tenant that never saved the section gets the defaults.
type MCPSettings struct {
	// Disabled refuses every MCP request of the organization (tokens and
	// keys) and every consent.
	Disabled bool `json:"disabled,omitempty"`
	// AnyClient lets members connect applications that are not verified;
	// they stay marked as such on the consent page.
	AnyClient bool `json:"any_client,omitempty"`
	// ClientHosts are host names whose Client ID Metadata Documents count
	// as verified, in addition to the platform list.
	ClientHosts []string `json:"client_hosts,omitempty"`
	// Scopes the organization's members may grant; empty means every scope.
	Scopes []string `json:"scopes,omitempty"`
	// APIKeysDisabled refuses oct_ keys on the MCP endpoint (they keep
	// working on the REST API).
	APIKeysDisabled bool `json:"api_keys_disabled,omitempty"`
	// RefreshDays bounds how long a connection lasts without the person
	// approving it again; 0 means 90.
	RefreshDays int `json:"refresh_days,omitempty"`
	// RequireDPoP accepts only DPoP-bound tokens (RFC 9449): a stolen token
	// is useless without the client's private key.
	RequireDPoP bool `json:"require_dpop,omitempty"`
	// DeviceFlowDisabled refuses terminal sign-in with a user code (the
	// device authorization grant) and stops the connections made that way.
	DeviceFlowDisabled bool `json:"device_flow_disabled,omitempty"`
	// MaxTLP is the most restrictive TLP level of a pentest campaign whose
	// content may be sent to AI applications; "" means amber. A campaign
	// above it is refused by every MCP pentest tool and prompt.
	MaxTLP string `json:"max_tlp,omitempty"`
	// NoWorkClients are the applications (by their id here) people may connect
	// but not give work to; NoWorkUnverified is the same for every application
	// nobody vouches for, however often one registers. Empty: every application
	// that may connect may take the work its person agreed to.
	NoWorkClients    []string `json:"no_work_clients,omitempty"`
	NoWorkUnverified bool     `json:"no_work_unverified,omitempty"`
	// ActsMode and Acts are when AI has to ask its person
	// (docs/specs/ai-acts.md): the one choice, and the kinds of work set
	// differently. Empty is the default.
	ActsMode string            `json:"acts_mode,omitempty"`
	Acts     map[string]string `json:"acts,omitempty"`
	// ActsLimits are how many findings one application changes for one person:
	// a limit by its ActsLimit, 0 for none; a limit that is absent is the
	// default. Chosen on the page of ActsMode.
	ActsLimits map[string]int `json:"acts_limits,omitempty"`
	// FindingDetails lets verified applications read the description, place
	// and evidence of findings, on connections approved after it was turned
	// on. It has its own switch: UpdateMCPSettings never changes it.
	FindingDetails *MCPFindingDetails `json:"finding_details,omitempty"`
}

// MCPFindingDetails says that the details switch is on, since when and by whom.
type MCPFindingDetails struct {
	At time.Time `json:"at"`
	By string    `json:"by"`
}

// AIActs is when AI has to ask in this organization.
func (s MCPSettings) AIActs() aiact.Settings { return aiact.ParseSettings(s.ActsMode, s.Acts) }

// DefaultMCPMaxTLP is the TLP limit for AI applications when none is set.
const DefaultMCPMaxTLP = "amber"

// mcpTLPLevels are the TLP levels (FIRST TLP 2.0), widest sharing first.
var mcpTLPLevels = []string{"clear", "green", "amber", "amber_strict", "red"}

// AIMaxTLP is the effective TLP limit for AI applications.
func (s MCPSettings) AIMaxTLP() string {
	if s.MaxTLP == "" {
		return DefaultMCPMaxTLP
	}
	return s.MaxTLP
}

// Validate checks the policy and normalizes host names to lower case.
func (s *MCPSettings) Validate() error {
	if len(s.NoWorkClients) > maxMCPNoWork {
		return fmt.Errorf("%w: at most %d applications without work", shared.ErrValidation, maxMCPNoWork)
	}
	for i, id := range s.NoWorkClients {
		c, err := shared.IDFromString(id)
		if err != nil {
			return fmt.Errorf("%w: an application without work is not a valid id", shared.ErrValidation)
		}
		s.NoWorkClients[i] = c.String()
	}
	slices.Sort(s.NoWorkClients)
	s.NoWorkClients = slices.Compact(s.NoWorkClients)
	if len(s.ClientHosts) > MaxMCPClientHosts {
		return fmt.Errorf("%w: at most %d client hosts", shared.ErrValidation, MaxMCPClientHosts)
	}
	seen := map[string]bool{}
	hosts := make([]string, 0, len(s.ClientHosts))
	for _, h := range s.ClientHosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if len(h) > mcpHostMaxLen || !mcpHostRe.MatchString(h) {
			return fmt.Errorf("%w: %q is not a host name (no scheme, path or wildcard)", shared.ErrValidation, h)
		}
		if !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	s.ClientHosts = hosts
	for _, sc := range s.Scopes {
		if !mcpScopeRe.MatchString(sc) {
			return fmt.Errorf("%w: unknown scope %q", shared.ErrValidation, sc)
		}
	}
	if s.MaxTLP != "" && !slices.Contains(mcpTLPLevels, s.MaxTLP) {
		return fmt.Errorf("%w: max_tlp must be one of clear, green, amber, amber_strict, red", shared.ErrValidation)
	}
	if err := aiact.ValidateChoice(s.ActsMode, s.Acts); err != nil {
		return err
	}
	if err := validateActsLimits(s.ActsLimits); err != nil {
		return err
	}
	if s.RefreshDays < 0 || s.RefreshDays > MaxMCPRefreshDays {
		return fmt.Errorf("%w: refresh_days must be between 1 and %d (or 0 for %s)", shared.ErrValidation, MaxMCPRefreshDays, mcpSettingsDefault)
	}
	return nil
}

// RefreshLimitDays is the effective connection lifetime in days.
func (s MCPSettings) RefreshLimitDays() int {
	if s.RefreshDays <= 0 {
		return MaxMCPRefreshDays
	}
	return s.RefreshDays
}

// UpdateMCPSettings replaces the tenant's MCP policy.
func (t *Tenant) UpdateMCPSettings(s MCPSettings) error {
	if err := s.Validate(); err != nil {
		return err
	}
	settings := t.TypedSettings()
	s.FindingDetails = settings.MCP.FindingDetails
	settings.MCP = s
	return t.UpdateSettings(settings)
}

// SetMCPFindingDetails turns the details switch on (at, by) or, with nil, off.
func (t *Tenant) SetMCPFindingDetails(d *MCPFindingDetails) error {
	settings := t.TypedSettings()
	settings.MCP.FindingDetails = d
	return t.UpdateSettings(settings)
}
