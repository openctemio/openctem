package proxypool

import (
	"context"
	"math"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Repository persists pools, endpoints and sensor assignments. Every method
// is tenant-scoped in SQL; ids of another tenant behave as not found.
type Repository interface {
	CreatePool(ctx context.Context, p *Pool) error
	// UpdatePool stores the fields the change set (Pool.Changes and
	// CarriesAnswered), not the endpoints.
	UpdatePool(ctx context.Context, p *Pool) error
	// DeletePool removes a pool and its endpoints; ErrPoolInUse while a
	// sensor is assigned to it.
	DeletePool(ctx context.Context, tenantID, id shared.ID) error
	// GetPool returns a pool with its endpoints (priority order) and the
	// number of sensors assigned to it.
	GetPool(ctx context.Context, tenantID, id shared.ID) (*Pool, error)
	// DefaultPool returns the tenant's default pool, nil when it has none.
	DefaultPool(ctx context.Context, tenantID shared.ID) (*Pool, error)
	ListPools(ctx context.Context, tenantID shared.ID) ([]*Pool, error)
	CountPools(ctx context.Context, tenantID shared.ID) (int, error)

	// ReplaceEndpoints makes endpoints the pool's whole list in one
	// transaction: rows whose id is not in it are deleted, the others
	// inserted or updated (address, label, priority, credentials, health),
	// and the pool's revision is stored. An answer in p (CarriesAnswered) is
	// stored with it; without one, ErrReachConfirm when the pool's answer
	// changed since p was read.
	ReplaceEndpoints(ctx context.Context, p *Pool, endpoints []*Endpoint) error
	// UpdateEndpoint stores an endpoint's enabled flag and health, and the
	// pool's revision.
	UpdateEndpoint(ctx context.Context, p *Pool, e *Endpoint) error
	// UpdateHealth locks the pool's endpoints, lets apply change their
	// health, and stores it, in one transaction.
	UpdateHealth(ctx context.Context, tenantID, poolID shared.ID, apply func([]*Endpoint)) error

	// GetAssignment returns a sensor's assignment, nil when it inherits.
	GetAssignment(ctx context.Context, tenantID, sensorID shared.ID) (*Assignment, error)
	ListAssignments(ctx context.Context, tenantID shared.ID) ([]Assignment, error)
	// SetAssignment stores a sensor's assignment (insert or replace). A
	// sensor or pool of another tenant, or a shared sensor, is refused by
	// the schema and reported as ErrSensorNotFound / ErrPoolNotFound.
	SetAssignment(ctx context.Context, tenantID shared.ID, a Assignment, by *shared.ID) error
	DeleteAssignment(ctx context.Context, tenantID, sensorID shared.ID) error

	// RecordCommandEgress stores the pool and endpoints the platform handed
	// a claimed command under one lease epoch (a repeat of the claim
	// replaces the endpoints). The pool must be the tenant's.
	RecordCommandEgress(ctx context.Context, rec CommandEgress) error
	// CloseCommandEgress sets the verdict of a command's recorded egress for
	// the sensor and lease epoch it was handed under, once; nil when there
	// is no open record (a direct job, another sensor or epoch, a repeat).
	CloseCommandEgress(ctx context.Context, tenantID, commandID, sensorID shared.ID, leaseEpoch int, v TaskVerdict, at time.Time) (*CommandEgress, error)
	// TaskSamples returns the verdicts on a pool's jobs since a time.
	TaskSamples(ctx context.Context, tenantID, poolID shared.ID, since time.Time) ([]TaskSample, error)
	// RecentJobs counts the tenant's pooled jobs that ended since a time,
	// per pool (pools without such jobs are absent).
	RecentJobs(ctx context.Context, tenantID shared.ID, since time.Time) (map[shared.ID]JobCounts, error)
}

// JobCounts is how many of a pool's jobs ended in a window, and how many of
// them reported hosts the pool could not carry.
type JobCounts struct {
	Total   int
	Faulted int
}

// CommandEgress is the proxy path the platform handed one command.
type CommandEgress struct {
	TenantID    shared.ID
	CommandID   shared.ID
	SensorID    shared.ID
	LeaseEpoch  int
	PoolID      shared.ID
	Revision    int
	AppliesTo   string
	EndpointIDs []string
}

// JobEgress is the "egress" member of a scan command a sensor receives: the
// pool and the endpoints it may use, never credentials. It is part of the
// signed payload.
type JobEgress struct {
	Mode      string        `json:"mode"`
	PoolID    string        `json:"pool_id"`
	Revision  int           `json:"revision"`
	Strategy  string        `json:"strategy"`
	AppliesTo string        `json:"applies_to"`
	Endpoints []JobEndpoint `json:"endpoints"`

	// AllQuarantined is set when the pool is enabled and has enabled
	// endpoints, but every one of them is quarantined now: the platform
	// holds the pool's jobs until the first quarantine ends (ResumesAt)
	// instead of handing out an empty list a sensor would fail the job on.
	// Neither is part of the payload a sensor receives.
	AllQuarantined bool       `json:"-"`
	ResumesAt      *time.Time `json:"-"`

	// Assigned: an administrator named this pool for the sensor; false: the
	// sensor inherits the organization's default pool. AppliesTo does not
	// say it: a named pool can carry public targets only. Not part of the
	// payload a sensor receives.
	Assigned bool `json:"-"`
}

// JobEndpoint is one endpoint of a JobEgress.
type JobEndpoint struct {
	ID     string  `json:"id"`
	Scheme string  `json:"scheme"`
	Host   string  `json:"host"`
	Port   int     `json:"port"`
	Weight float64 `json:"weight"`
	Auth   bool    `json:"auth"`
}

// BuildJobEgress is the egress of a job on pool p: its enabled endpoints that
// may carry traffic now, in priority order, with their weights. No endpoint
// left still yields the pool, with an empty list, never direct: when every
// enabled endpoint is quarantined the result says so (AllQuarantined,
// ResumesAt) and the platform holds the job until one is back; a disabled
// pool, or one without enabled endpoints, fails the job on the sensor.
func BuildJobEgress(p *Pool, appliesTo string, now time.Time) JobEgress {
	out := JobEgress{Mode: ModePool, PoolID: p.ID.String(), Revision: p.Revision, Strategy: p.Strategy,
		AppliesTo: appliesTo, Endpoints: []JobEndpoint{}}
	if !p.Enabled {
		// A disabled pool a sensor is assigned to: the job fails closed on
		// the sensor (no usable endpoint), it never goes direct.
		return out
	}
	enabled := 0
	for _, e := range p.Endpoints {
		if !e.Enabled {
			continue
		}
		enabled++
		w := e.Health.Weight(now)
		if w <= 0 {
			if u := e.Health.QuarantinedUntil; u != nil && (out.ResumesAt == nil || u.Before(*out.ResumesAt)) {
				t := *u
				out.ResumesAt = &t
			}
			continue
		}
		out.Endpoints = append(out.Endpoints, JobEndpoint{ID: e.ID.String(), Scheme: e.Scheme, Host: e.Host, Port: e.Port,
			Weight: math.Round(w*10000) / 10000, Auth: e.HasCredentials()})
	}
	if len(out.Endpoints) > 0 || enabled == 0 {
		out.ResumesAt = nil
		return out
	}
	out.AllQuarantined = true
	return out
}
