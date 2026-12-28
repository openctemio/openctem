package approvalpolicy

import (
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Approval levels of an organization (the values of the tenant settings
// finding_approvals.fp_approval and finding_approvals.accept_approval).
const (
	FPLevelAll          = "all"
	FPLevelHighAndAbove = "high_and_above"
	FPLevelOff          = "off"
)

// Tier reason codes (besides the class reasons in facts.go).
const (
	ReasonPlatformFloor      = "platform_floor"
	ReasonPlatformDefault    = "platform_default"
	ReasonOrganizationPolicy = "organization_policy"
	ReasonFPLevel            = "fp_level"
	ReasonAcceptLevel        = "accept_level"
	// ReasonRuleLevel: a suppression rule follows the organization's
	// false-positive or risk acceptance level (research note 549 OD-6).
	ReasonRuleLevel           = "rule_level"
	ReasonRequesterCannotSelf = "requester_cannot_decide_alone"
	ReasonRequesterOwnsAsset  = "requester_owns_asset"
	// ReasonAutomationCannotSelf: an automation made the request; a person
	// always decides it, whatever the organization's approval level.
	ReasonAutomationCannotSelf = "automation_cannot_decide"
	// ReasonChangedByAnother: somebody other than the requester changed what
	// the rule matches, so the requester does not decide it alone.
	ReasonChangedByAnother   = "changed_by_another_person"
	ReasonGroupDecision      = "group_decision"
	ReasonPoolFallback       = "security_pool_fallback"
	ReasonNoEligibleApprover = "no_eligible_approver"
	ReasonNotEnoughApprovers = "not_enough_eligible_approvers"
	ReasonActorExtraSignoff  = "actor_request_extra_signoff"
)

// ExcludeReason says why a member may not approve a request.
type ExcludeReason string

const (
	ExcludedRequester  ExcludeReason = "requester"
	ExcludedAssetOwner ExcludeReason = "asset_owner"
	ExcludedAssignee   ExcludeReason = "assignee"
	// ExcludedEditor: the person changed what a waiting rule matches.
	ExcludedEditor ExcludeReason = "editor"
	// ExcludedWorkGiver: the person gave an AI agent the work in which it made
	// the request.
	ExcludedWorkGiver ExcludeReason = "work_giver"
)

// Candidate is one member of the approver pool: they hold the kind's approve
// permission and have the subject in their data scope. InSecurityPool: they
// are in the organization's security pool group.
type Candidate struct {
	UserID         shared.ID
	InSecurityPool bool
}

// Request is everything the evaluator needs about one request. The caller
// reads it on the server.
type Request struct {
	Kind  Kind
	Facts Facts
	// RequesterID is the person who asks (zero for an actor: AI triage, VEX,
	// a ticket integration).
	RequesterID shared.ID
	// ActorMade: a platform actor (AI triage, VEX, a ticket integration)
	// made the request. Nobody vouched for it, and the account that triggered
	// an actor (the person who moved a ticket) is not known to the platform
	// as a member, so the request needs one sign-off more than its tier asks.
	ActorMade bool
	// RequesterCanApprove: the requester holds the approve permission and
	// the subject is in their data scope (only then may they decide alone).
	RequesterCanApprove bool
	// AutomationMade: an automation step made the request (on behalf of its
	// owner). It is never decided by one person, even when the organization's
	// level would let the owner decide alone (RFC-125 D9).
	AutomationMade bool
	// FPLevel is the organization's false-positive level in force (false
	// positives only; "" = all).
	FPLevel string
	// AcceptLevel is the organization's risk acceptance level in force
	// (accepted risks of one finding only; "" = all).
	AcceptLevel string
	// AssetOwners are the people who own the subject's asset (user owners
	// and members of owner groups).
	AssetOwners []shared.ID
	// AssigneeID is the finding's assignee, if any.
	AssigneeID *shared.ID
	// Editors are the people who changed what a waiting rule matches (rule
	// id, tool or path) since it was made. None of them signs off.
	Editors []shared.ID
	// WorkGiver gave an AI agent the work in which it made the request; they
	// do not sign it off.
	WorkGiver *shared.ID
	// Approvers is the approver pool.
	Approvers []Candidate
	// SecurityPoolConfigured: the organization named a security pool group.
	SecurityPoolConfigured bool
}

// Result is the evaluation of one request.
type Result struct {
	Kind  Kind  `json:"kind"`
	Class Class `json:"risk_class"`
	Tier  Tier  `json:"tier"`
	Floor Tier  `json:"floor"`
	// Needed is the tier the facts ask for under the policy and the levels,
	// before the checks of who made the request.
	Needed Tier `json:"-"`
	// Required is how many people other than the requester must sign off.
	Required int `json:"required_approvals"`
	// Reasons explain the class and the tier (stable codes).
	Reasons []string `json:"reasons"`
	// SecurityPool: a sign-off must come from the security pool.
	SecurityPool bool `json:"security_pool"`
	// PoolFallback: nobody in the security pool is eligible (or there is no
	// pool), so the approver pool stands in.
	PoolFallback bool `json:"security_pool_fallback"`
	// StepUp: the approver must have re-authenticated recently.
	StepUp bool `json:"step_up"`
	// MaxAcceptance is the longest end of an accepted risk (0 otherwise).
	MaxAcceptance time.Duration `json:"-"`
	// DecideWithin is how long the request waits for a decision.
	DecideWithin time.Duration `json:"-"`
	// Eligible are the people who may sign off; EligiblePool those of them
	// in the security pool.
	Eligible     []shared.ID `json:"-"`
	EligiblePool []shared.ID `json:"-"`
	// Excluded says why members of the approver pool may not sign off.
	Excluded map[shared.ID]ExcludeReason `json:"-"`
	// MinNoteLength is the shortest note the request carries.
	MinNoteLength int `json:"min_note_length"`
	// stepUpAll: the organization asks every approver to re-authenticate.
	stepUpAll bool
}

// ForWaiting is the evaluation of a request that is already waiting. Tier
// single is decided when the request is made; one that waits all the same
// (its requester's own approval failed, or the policy relaxed since) is
// decided by one other eligible person. Under single nobody could sign it.
func (r Result) ForWaiting() Result {
	if r.Tier == TierSingle {
		r.Tier = TierPeer
		r.Required += TierPeer.RequiredApprovals() // keeps an actor's extra sign-off
		r.StepUp = r.stepUpAll
	}
	return r
}

// SinglePerson reports whether the requester decides alone.
func (r Result) SinglePerson() bool { return r.Tier == TierSingle }

// Satisfiable reports whether enough eligible people exist to complete the
// request.
func (r Result) Satisfiable() bool {
	if r.Tier == TierSingle {
		return true
	}
	if len(r.Eligible) < r.Required {
		return false
	}
	if r.SecurityPool && !r.PoolFallback && len(r.EligiblePool) == 0 {
		return false
	}
	return true
}

func containsID(ids []shared.ID, id shared.ID) bool {
	for _, v := range ids {
		if v == id {
			return true
		}
	}
	return false
}

// Evaluate decides one request under policy p.
func Evaluate(p Policy, r Request) Result {
	threshold := p.EPSS()
	class, reasons := ClassOf(r.Kind, r.Facts, threshold)
	res := Result{Kind: r.Kind, Class: class, Floor: Floor(r.Kind, class), Reasons: reasons}

	tier := p.TierFor(r.Kind, class)
	switch {
	case p.cellSet(r.Kind, class):
		res.Reasons = append(res.Reasons, ReasonOrganizationPolicy)
	case tier == res.Floor:
		res.Reasons = append(res.Reasons, ReasonPlatformFloor)
	default:
		res.Reasons = append(res.Reasons, ReasonPlatformDefault)
	}
	if r.Kind == KindFalsePositive {
		// The organization's false-positive level replaces the default;
		// an explicit cell still raises it.
		level := fpLevelTier(r.FPLevel, MaterialForFalsePositive(r.Facts, threshold))
		if p.cellSet(r.Kind, class) {
			tier = MaxTier(level, tier)
		} else {
			tier = level
		}
		res.Reasons = append(res.Reasons, ReasonFPLevel)
	}
	if r.Kind == KindAccepted && !LevelNeedsSecond(r.AcceptLevel, MaterialForFalsePositive(r.Facts, threshold)) {
		// The organization's risk acceptance level lets one person decide:
		// the floor drops to single, and only an organization cell above
		// the platform default still applies.
		res.Floor = TierSingle
		tier = acceptedLevelTier(p, class)
		res.Reasons = append(res.Reasons, ReasonAcceptLevel)
	}
	if r.Kind.IsRule() {
		// A suppression rule follows the same levels as single decisions:
		// the false-positive level for a false-positive rule, the risk
		// acceptance level otherwise, judged on the worst finding it
		// matches. Under a level that lets one person decide, the floor
		// drops to single and only an organization cell above the platform
		// default still applies. The requester checks below keep the
		// floors: automation never approves its own rule, a requester who
		// may not approve rules or owns a matched asset asks another person.
		level := r.FPLevel
		if r.Kind == KindRuleAccepted {
			level = r.AcceptLevel
		}
		var alone bool
		if tier, res.Floor, alone = ruleTier(p, r.Kind, level, r.Facts); alone {
			res.Reasons = append(res.Reasons, ReasonRuleLevel)
		}
	}
	tier = MaxTier(res.Floor, tier)
	res.Needed = tier

	isOwner := func(id shared.ID) bool { return containsID(r.AssetOwners, id) }
	if tier == TierSingle {
		switch {
		case r.AutomationMade:
			tier = TierPeer
			res.Reasons = append(res.Reasons, ReasonAutomationCannotSelf)
		case r.RequesterID.IsZero() || !r.RequesterCanApprove:
			tier = TierPeer
			res.Reasons = append(res.Reasons, ReasonRequesterCannotSelf)
		case isOwner(r.RequesterID):
			// A person never hides a risk on an asset they own alone.
			tier = TierPeer
			res.Reasons = append(res.Reasons, ReasonRequesterOwnsAsset)
		case changedByAnother(r):
			tier = TierPeer
			res.Reasons = append(res.Reasons, ReasonChangedByAnother)
		}
	}
	res.Tier = tier
	res.Required = tier.RequiredApprovals()
	if r.ActorMade {
		res.Required++
		res.Reasons = append(res.Reasons, ReasonActorExtraSignoff)
	}
	res.SecurityPool = tier.NeedsSecurityPool()
	res.StepUp = tier.NeedsStepUp() || (p.StepUpAllTiers && tier != TierSingle)
	res.stepUpAll = p.StepUpAllTiers
	res.MinNoteLength = tier.MinNoteLength()
	res.DecideWithin = p.DecideWithin()
	if r.Kind.IsAcceptance() {
		res.MaxAcceptance = p.AcceptanceCap(r.Facts)
	}
	res.fillPools(p, r, isOwner)
	return res
}

// changedByAnother reports whether somebody other than the requester changed
// what the rule matches.
func changedByAnother(r Request) bool {
	for _, id := range r.Editors {
		if id != r.RequesterID {
			return true
		}
	}
	return false
}

// fillPools computes who may sign off.
func (res *Result) fillPools(p Policy, r Request, isOwner func(shared.ID) bool) {
	res.Excluded = map[shared.ID]ExcludeReason{}
	for _, c := range r.Approvers {
		switch {
		case !r.RequesterID.IsZero() && c.UserID == r.RequesterID:
			res.Excluded[c.UserID] = ExcludedRequester
		case r.WorkGiver != nil && c.UserID == *r.WorkGiver:
			res.Excluded[c.UserID] = ExcludedWorkGiver
		case containsID(r.Editors, c.UserID):
			res.Excluded[c.UserID] = ExcludedEditor
		case isOwner(c.UserID):
			res.Excluded[c.UserID] = ExcludedAssetOwner
		case p.ExcludeAssignee && r.AssigneeID != nil && c.UserID == *r.AssigneeID:
			res.Excluded[c.UserID] = ExcludedAssignee
		default:
			if !containsID(res.Eligible, c.UserID) {
				res.Eligible = append(res.Eligible, c.UserID)
				if c.InSecurityPool && r.SecurityPoolConfigured {
					res.EligiblePool = append(res.EligiblePool, c.UserID)
				}
			}
		}
	}
	res.finishPools(p, r.SecurityPoolConfigured)
}

// LevelNeedsSecond reports whether an approval level (false positive or
// risk acceptance) asks for a second person on a finding that is material
// or not: all (and anything unknown) always, high_and_above for a material
// finding, off never.
func LevelNeedsSecond(level string, material bool) bool {
	switch level {
	case FPLevelOff:
		return false
	case FPLevelHighAndAbove:
		return material
	}
	return true
}

// acceptedLevelTier is the tier of an accepted risk the organization's level
// lets one person decide: single, unless the organization's cell for the
// class sits above the platform default (an explicit tightening).
func acceptedLevelTier(p Policy, class Class) Tier {
	if p.cellSet(KindAccepted, class) {
		if t := p.TierFor(KindAccepted, class); t.Rank() > Default(KindAccepted, class).Rank() {
			return t
		}
	}
	return TierSingle
}

// ruleLevelTier is the tier of a suppression rule the organization's level
// lets one person decide: single, unless the organization's cell for the
// kind and class sits above the platform default (an explicit tightening).
func ruleLevelTier(p Policy, k Kind, class Class) Tier {
	if p.cellSet(k, class) {
		if t := p.TierFor(k, class); t.Rank() > Default(k, class).Rank() {
			return t
		}
	}
	return TierSingle
}

// AcceptedTier is the tier an accepted risk with facts f needs under policy
// p and the risk acceptance level: the policy's tier, or what the level lets
// one person decide (before the requester checks of Evaluate).
func AcceptedTier(p Policy, level string, f Facts) Tier {
	class, _ := ClassOf(KindAccepted, f, p.EPSS())
	if !LevelNeedsSecond(level, MaterialForFalsePositive(f, p.EPSS())) {
		return acceptedLevelTier(p, class)
	}
	return p.TierFor(KindAccepted, class)
}

// fpLevelTier is the false-positive tier the organization's level gives.
func fpLevelTier(level string, material bool) Tier {
	if LevelNeedsSecond(level, material) {
		return TierPeer
	}
	return TierSingle
}

// Combine merges the evaluations of every finding a group decision covers
// into one: the highest class and tier (never below peer), the most
// approvals, the union of exclusions and only the people eligible for every
// member. Each member keeps its own acceptance cap (the caller applies it
// per member); MaxAcceptance here is the shortest.
func Combine(p Policy, securityPoolConfigured bool, results []Result) Result {
	if len(results) == 0 {
		return Result{Tier: TierPeer, Required: 1, Class: ClassStandard, Floor: TierPeer, MinNoteLength: 1,
			DecideWithin: p.DecideWithin(), Excluded: map[shared.ID]ExcludeReason{},
			Reasons: []string{ReasonGroupDecision, ReasonNoEligibleApprover}}
	}
	out := Result{Kind: results[0].Kind, Class: ClassStandard, Tier: TierPeer, Floor: TierPeer,
		Excluded: map[shared.ID]ExcludeReason{}, Reasons: []string{ReasonGroupDecision}}
	seen := map[string]bool{ReasonGroupDecision: true}
	eligible, pool := map[shared.ID]int{}, map[shared.ID]int{}
	for _, r := range results {
		out.mergeMember(r, seen)
		for _, id := range r.Eligible {
			eligible[id]++
		}
		for _, id := range r.EligiblePool {
			pool[id]++
		}
	}
	for id, n := range eligible {
		if _, excluded := out.Excluded[id]; n == len(results) && !excluded {
			out.Eligible = append(out.Eligible, id)
			if pool[id] == len(results) {
				out.EligiblePool = append(out.EligiblePool, id)
			}
		}
	}
	sortIDs(out.Eligible)
	sortIDs(out.EligiblePool)
	out.Required = out.Tier.RequiredApprovals()
	out.SecurityPool = out.Tier.NeedsSecurityPool()
	out.StepUp = out.StepUp || out.Tier.NeedsStepUp()
	out.MinNoteLength = out.Tier.MinNoteLength()
	out.finishPools(p, securityPoolConfigured)
	return out
}

// mergeMember folds one member's evaluation into a group's.
func (res *Result) mergeMember(r Result, seen map[string]bool) {
	res.Class = MaxClass(res.Class, r.Class)
	res.Tier = MaxTier(res.Tier, r.Tier)
	res.Floor = MaxTier(res.Floor, r.Floor)
	res.StepUp = res.StepUp || r.StepUp
	if res.MaxAcceptance == 0 || (r.MaxAcceptance > 0 && r.MaxAcceptance < res.MaxAcceptance) {
		res.MaxAcceptance = r.MaxAcceptance
	}
	if res.DecideWithin == 0 || r.DecideWithin < res.DecideWithin {
		res.DecideWithin = r.DecideWithin
	}
	for _, reason := range r.Reasons {
		switch reason {
		case ReasonNoEligibleApprover, ReasonNotEnoughApprovers, ReasonPoolFallback:
			continue // recomputed for the group
		}
		if !seen[reason] {
			seen[reason] = true
			res.Reasons = append(res.Reasons, reason)
		}
	}
	for id, why := range r.Excluded {
		if _, ok := res.Excluded[id]; !ok {
			res.Excluded[id] = why
		}
	}
}

// finishPools decides the security-pool fallback and explains a request
// nobody (or not enough people) can complete.
func (res *Result) finishPools(p Policy, securityPoolConfigured bool) {
	res.PoolFallback = false
	if res.SecurityPool && len(res.EligiblePool) == 0 && !(p.SecurityPoolStrict && securityPoolConfigured) {
		res.PoolFallback = true
		res.Reasons = append(res.Reasons, ReasonPoolFallback)
	}
	if res.Tier == TierSingle {
		return
	}
	switch {
	case len(res.Eligible) == 0 || (res.SecurityPool && !res.PoolFallback && len(res.EligiblePool) == 0):
		res.Reasons = append(res.Reasons, ReasonNoEligibleApprover)
	case len(res.Eligible) < res.Required:
		res.Reasons = append(res.Reasons, ReasonNotEnoughApprovers)
	}
}

func sortIDs(ids []shared.ID) {
	sort.Slice(ids, func(i, j int) bool { return ids[i].String() < ids[j].String() })
}

// Signoff is one approval already given.
type Signoff struct {
	UserID         shared.ID
	InSecurityPool bool
}

// Refusal codes of a sign-off (stable, returned by the API).
const (
	CodeApproverNotEligible = "APPROVER_NOT_ELIGIBLE"
	// CodeApprovalByGiver: the signer gave an AI agent the work in which it
	// made the request.
	CodeApprovalByGiver    = "APPROVAL_BY_GIVER"
	CodeNoEligibleApprover = "NO_ELIGIBLE_APPROVER"
)

// Refusal reasons beyond ExcludeReason.
const (
	RefusedNotInPool     = "not_in_security_pool"
	RefusedAlreadySigned = "already_signed"
	RefusedNotApprover   = "not_an_approver"
)

// RefusalError is a refused sign-off with a stable code and reason.
type RefusalError struct {
	Code   string
	Reason string
	msg    string
}

func (e *RefusalError) Error() string { return e.msg }

// Unwrap lets callers map the refusal to an HTTP status.
func (e *RefusalError) Unwrap() error {
	if e.Code == CodeNoEligibleApprover {
		return shared.ErrConflict
	}
	return shared.ErrForbidden
}

// IsRefusal reports whether err is a refused sign-off and returns it.
func IsRefusal(err error) (*RefusalError, bool) {
	var r *RefusalError
	if errors.As(err, &r) {
		return r, true
	}
	return nil, false
}

func refuse(code, reason, msg string) error {
	return &RefusalError{Code: code, Reason: reason, msg: msg}
}

// NewRefusal builds a refused sign-off (for stores that detect one, such as
// a second sign-off by the same person).
func NewRefusal(code, reason, msg string) error { return refuse(code, reason, msg) }

// ValidPrior keeps the sign-offs whose signer still qualifies under r (the
// facts or the pools may have changed since they signed).
func (r Result) ValidPrior(prior []Signoff) []Signoff {
	out := make([]Signoff, 0, len(prior))
	for _, s := range prior {
		if containsID(r.Eligible, s.UserID) {
			s.InSecurityPool = containsID(r.EligiblePool, s.UserID)
			out = append(out, s)
		}
	}
	return out
}

// Sign checks that signer may sign off now, given the sign-offs already
// collected, and reports whether this sign-off completes the request.
func (r Result) Sign(signer shared.ID, prior []Signoff) (complete bool, err error) {
	if r.Tier == TierSingle {
		return false, refuse(CodeApproverNotEligible, string(ExcludedRequester), "this request is decided by its requester")
	}
	for _, s := range prior {
		if s.UserID == signer {
			return false, refuse(CodeApproverNotEligible, RefusedAlreadySigned, "you already approved this request; another person must approve it too")
		}
	}
	if why, ok := r.Excluded[signer]; ok {
		if why == ExcludedWorkGiver {
			return false, refuse(CodeApprovalByGiver, string(why), excludedMessage(why))
		}
		return false, refuse(CodeApproverNotEligible, string(why), excludedMessage(why))
	}
	if !containsID(r.Eligible, signer) {
		return false, refuse(CodeApproverNotEligible, RefusedNotApprover, "you may not approve this request")
	}
	if !r.Satisfiable() {
		return false, refuse(CodeNoEligibleApprover, ReasonNotEnoughApprovers,
			fmt.Sprintf("this request needs %d approver(s) and the organization does not have enough eligible people; change the approval policy or ask an administrator", r.Required))
	}
	valid := r.ValidPrior(prior)
	inPool := containsID(r.EligiblePool, signer)
	if r.SecurityPool && !r.PoolFallback {
		poolSigned := false
		for _, s := range valid {
			poolSigned = poolSigned || s.InSecurityPool
		}
		// The last required sign-off must come from the pool when none of
		// the earlier ones did.
		if !poolSigned && !inPool && len(valid)+1 >= r.Required {
			return false, refuse(CodeApproverNotEligible, RefusedNotInPool, "this request needs an approver from the security pool")
		}
	}
	return len(valid)+1 >= r.Required, nil
}

func excludedMessage(why ExcludeReason) string {
	switch why {
	case ExcludedRequester:
		return "you cannot approve your own request"
	case ExcludedAssetOwner:
		return "you own the asset of this finding; another person must approve"
	case ExcludedWorkGiver:
		return "you gave the AI agent this work; another person must approve what it requests"
	case ExcludedEditor:
		return "you changed what this exception matches; another person must approve it"
	case ExcludedAssignee:
		return "you are assigned to this finding; another person must approve"
	}
	return "you may not approve this request"
}
