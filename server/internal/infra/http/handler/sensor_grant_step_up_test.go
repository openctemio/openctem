package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/sensorgrant"
	"github.com/openctemio/openctem/server/internal/infra/http/middleware"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/stepup"
)

type fixedRecentAuth struct {
	at  time.Time
	err error
}

func (f fixedRecentAuth) RecentAuthAt(context.Context, string, string, string) (time.Time, error) {
	return f.at, f.err
}

// sensitivePolicy is a saved policy with the sensitive tier set to p.
type sensitivePolicy struct{ rule stepup.Rule }

func (s sensitivePolicy) StepUpPolicy(context.Context, string) (stepup.Policy, error) {
	p := stepup.DefaultPolicy()
	p.Sensitive = s.rule
	return p, nil
}

// Widening a sensor's grant is a sensitive action: it follows the
// organization's sensitive rule (here once per 10 minutes).
func TestStepUpWideningApprover(t *testing.T) {
	const window = 10 * time.Minute
	on := sensitivePolicy{rule: stepup.Rule{Mode: stepup.ModeWindow, Window: stepup.Window10m}}
	session := func() context.Context {
		ctx := context.WithValue(context.Background(), middleware.UserIDKey, "u1")
		ctx = context.WithValue(ctx, middleware.TenantIDKey, "t1")
		return context.WithValue(ctx, middleware.SessionIDKey, "s1")
	}
	cases := []struct {
		name    string
		ctx     context.Context
		checker middleware.RecentAuthChecker
		want    error
	}{
		{"recent sign-in widens", session(), fixedRecentAuth{at: time.Now().Add(-time.Minute)}, nil},
		{"stale session needs step-up", session(), fixedRecentAuth{at: time.Now().Add(-window - time.Second)}, middleware.ErrStepUpRequired},
		{"unknown session needs step-up", session(), fixedRecentAuth{err: middleware.ErrNoRecentAuth}, middleware.ErrStepUpRequired},
		{"no user session cannot step up", context.Background(), fixedRecentAuth{at: time.Now()}, middleware.ErrStepUpUnavailable},
		{"no checker cannot step up", session(), nil, middleware.ErrStepUpUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			a := StepUpWideningApprover{Checker: tc.checker, Policies: on}
			err := a.ApproveWidening(tc.ctx, sensorgrant.Actor{}, sensordom.Grant{}, sensordom.Grant{}, []string{"trust_level"})
			if !errors.Is(err, tc.want) && !(tc.want == nil && err == nil) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}

	// A proof the server verified in this request (a pairing approval)
	// stands for the recent re-authentication; without it a stale session
	// still needs a step-up.
	t.Run("verified step-up in the request widens", func(t *testing.T) {
		stale := StepUpWideningApprover{Checker: fixedRecentAuth{at: time.Now().Add(-window - time.Hour)}, Policies: on}
		if err := stale.ApproveWidening(session(), sensorgrant.Actor{StepUpVerified: true}, sensordom.Grant{}, sensordom.Grant{}, nil); err != nil {
			t.Fatalf("verified step-up refused: %v", err)
		}
		if err := stale.ApproveWidening(session(), sensorgrant.Actor{}, sensordom.Grant{}, sensordom.Grant{}, nil); !errors.Is(err, middleware.ErrStepUpRequired) {
			t.Fatalf("stale session without a verified step-up: %v", err)
		}
	})

	t.Run("lookup failure fails closed", func(t *testing.T) {
		boom := errors.New("db down")
		a := StepUpWideningApprover{Checker: fixedRecentAuth{err: boom}, Policies: on}
		if err := a.ApproveWidening(session(), sensorgrant.Actor{}, sensordom.Grant{}, sensordom.Grant{}, nil); !errors.Is(err, boom) {
			t.Fatalf("got %v, want the lookup error", err)
		}
	})

	// With the sensitive tier off (no saved policy) a session widens without
	// a new proof; an API key is still refused.
	t.Run("sensitive off", func(t *testing.T) {
		stale := fixedRecentAuth{at: time.Now().Add(-window - time.Hour)}
		for name, pol := range map[string]middleware.StepUpPolicyProvider{"no provider": nil, "off": sensitivePolicy{rule: stepup.Rule{Mode: stepup.ModeOff}}} {
			a := StepUpWideningApprover{Checker: stale, Policies: pol}
			if err := a.ApproveWidening(session(), sensorgrant.Actor{}, sensordom.Grant{}, sensordom.Grant{}, nil); err != nil {
				t.Errorf("%s: session refused: %v", name, err)
			}
			key := context.WithValue(session(), middleware.APIKeyIDKey, "k1")
			if err := a.ApproveWidening(key, sensorgrant.Actor{}, sensordom.Grant{}, sensordom.Grant{}, nil); !errors.Is(err, middleware.ErrStepUpUnavailable) {
				t.Errorf("%s: an API key: got %v, want ErrStepUpUnavailable", name, err)
			}
		}
	})
}

func TestWriteGrantErrorStepUp(t *testing.T) {
	h := &SensorHandler{}
	for err, code := range map[error]string{
		middleware.ErrStepUpRequired:    string(middleware.CodeStepUpRequired),
		middleware.ErrStepUpUnavailable: string(middleware.CodeStepUpUnavailable),
	} {
		rec := httptest.NewRecorder()
		h.writeGrantError(rec, err)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("%v: status %d, want 403", err, rec.Code)
		}
		var body struct {
			Code string `json:"code"`
		}
		if e := json.Unmarshal(rec.Body.Bytes(), &body); e != nil || body.Code != code {
			t.Fatalf("%v: body %s, want code %s", err, rec.Body.String(), code)
		}
	}
}
