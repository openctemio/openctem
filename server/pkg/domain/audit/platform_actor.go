package audit

import (
	"regexp"
	"slices"
	"strings"
)

// PlatformActor is the actor an organization reads for everything a platform
// administrator did (docs/specs/organization-log-names-no-administrator.md).
const PlatformActor = "platform-admin"

// PlatformActorPrefixes are the actors stored for a platform administrator, each
// followed by the person's e-mail address: the console, a console page that
// needs no support grant, and a support session.
var PlatformActorPrefixes = []string{"platform-admin:", "console:", "support:"}

// PlatformPersonKeys are the metadata keys that hold a platform administrator's
// e-mail address.
var PlatformPersonKeys = []string{"platform_admin", "support_admin"}

// requestedByKey names the administrator who proposed an SSO change, in the
// entry of the owner who decided it.
const requestedByKey = "requested_by"

// SupportNameKey is the metadata key with the name of the administrator an owner
// gave support access to. Entries of earlier versions do not have it.
const SupportNameKey = "support_admin_name"

const platformPerson = "platform administrator"

// ControlPlaneActor is the actor of a change by a hosted service's control
// plane: a program, not a person.
const ControlPlaneActor = "control-plane"

// plainPlatformActor reports whether an entry was stored with the plain e-mail
// address of a platform administrator as its actor. Versions up to v0.38 wrote
// the idle policy that way, with the administrators' internal reason. Only
// platform administrators and the control plane change that policy.
func plainPlatformActor(action Action, actor string) bool {
	if action != ActionTenantIdlePolicyChanged || actor == "" || actor == ControlPlaneActor {
		return false
	}
	_, prefixed := platformPersonOf(actor)
	return !prefixed
}

// platformPersonOf returns the address in a stored platform actor, and whether
// the actor is one.
func platformPersonOf(actor string) (string, bool) {
	if actor == PlatformActor {
		return "", true
	}
	for _, p := range PlatformActorPrefixes {
		if email, ok := strings.CutPrefix(actor, p); ok {
			return email, true
		}
	}
	return "", false
}

// ReadableActor is a stored actor as an organization may read it.
func ReadableActor(actor string) string {
	if _, ok := platformPersonOf(actor); ok {
		return PlatformActor
	}
	return actor
}

// HidePlatformPerson returns a stored actor as an organization may read it, and
// what takes the person's address out of the values of the same entry.
func HidePlatformPerson(actor string) (string, func(any) any) {
	email, ok := platformPersonOf(actor)
	if !ok {
		return actor, func(v any) any { return v }
	}
	hide := hider([]string{email}, platformPerson)
	return PlatformActor, func(v any) any { return hideIn(v, hide) }
}

// MarkPlatformActor says that the actor's id is a platform administrator's.
func (a *AuditLog) MarkPlatformActor() *AuditLog {
	a.platformActor = true
	return a
}

// WithSupportName sets the name of the administrator a support entry is about.
func (a *AuditLog) WithSupportName(name string) *AuditLog {
	a.supportName = name
	return a
}

// ActorName is the name of the platform administrator who acted in a support
// session, on an entry from ForOrganization. It is empty for everybody else.
func (a *AuditLog) ActorName() string { return a.actorName }

// readableSupportName is the name an organization reads in a support entry: an
// owner gave that person access. A name that holds an address is not shown.
func (a *AuditLog) readableSupportName() string {
	name := strings.TrimSpace(a.supportName)
	if a.resourceType != ResourceTypeSupportGrant || strings.Contains(name, "@") {
		return ""
	}
	return name
}

// ForOrganization returns the entry as the organization may read it: a platform
// administrator is "platform-admin", without id, address, browser, session or
// second-step detail, and their e-mail address is taken out of every text. Only
// an entry of support access keeps the person's name. The stored entry does not
// change. An entry without such a person is returned as it is.
func (a *AuditLog) ForOrganization() *AuditLog {
	if a == nil {
		return nil
	}
	email, platform := platformPersonOf(a.actorEmail)
	plain := plainPlatformActor(a.action, a.actorEmail)
	if a.platformActor || plain {
		platform = true
		if email == "" && a.actorEmail != PlatformActor {
			email = a.actorEmail
		}
	}
	people := []string{email}
	keys := PlatformPersonKeys
	if a.action == ActionSSOChangeApproved || a.action == ActionSSOChangeRejected {
		keys = append([]string{requestedByKey}, keys...)
	}
	named := false
	for _, k := range keys {
		if v, ok := a.metadata[k]; ok {
			named = true
			if s, ok := v.(string); ok {
				people = append(people, s)
			}
		}
	}
	if !platform && !named {
		return a
	}

	out := *a
	name := a.readableSupportName()
	inText, inValue := platformPerson, PlatformActor
	if name != "" {
		inText, inValue = name, name
	}
	hide := hider(people, inText)
	out.message, out.resourceName = hide(a.message), hide(a.resourceName)
	out.metadata = make(map[string]any, len(a.metadata))
	for k, v := range a.metadata {
		out.metadata[k] = hideIn(v, hide)
	}
	for _, k := range keys {
		if _, ok := out.metadata[k]; ok {
			out.metadata[k] = inValue
		}
	}
	delete(out.metadata, SupportNameKey) // support_admin says it
	if a.changes != nil {
		ch := *a.changes
		ch.Before, ch.After = hideMap(ch.Before, hide), hideMap(ch.After, hide)
		out.changes = &ch
	}
	if platform {
		out.actorID, out.actorEmail, out.actorName = nil, PlatformActor, name
		out.actorIP, out.actorUserAgent, out.sessionID = "", "", ""
		delete(out.metadata, "step_up")
		delete(out.metadata, "actor_id") // audit.chain_rebaselined: their account
	}
	if plain {
		delete(out.metadata, "reason") // written for administrators only
	}
	return &out
}

// hider replaces the addresses in a text with by, whatever their case.
func hider(people []string, by string) func(string) string {
	var parts []string
	for _, p := range people {
		if p = strings.TrimSpace(p); p != "" {
			parts = append(parts, regexp.QuoteMeta(p))
		}
	}
	// The longest first: one address can begin with another.
	slices.SortFunc(parts, func(a, b string) int { return len(b) - len(a) })
	if len(parts) == 0 {
		return func(s string) string { return s }
	}
	re := regexp.MustCompile("(?i)" + strings.Join(parts, "|"))
	return func(s string) string { return re.ReplaceAllLiteralString(s, by) }
}

func hideMap(m map[string]any, hide func(string) string) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = hideIn(v, hide)
	}
	return out
}

func hideIn(v any, hide func(string) string) any {
	switch x := v.(type) {
	case string:
		return hide(x)
	case map[string]any:
		return hideMap(x, hide)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = hideIn(e, hide)
		}
		return out
	case []string:
		out := make([]string, len(x))
		for i, e := range x {
			out[i] = hide(e)
		}
		return out
	}
	return v
}
