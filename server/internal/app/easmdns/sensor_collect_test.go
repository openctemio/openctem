package easmdns

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"testing"

	"github.com/openctemio/contract/dnsposture"
	"github.com/openctemio/contract/dnsposture/zones"

	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

type fakeJobs struct {
	tenant             shared.ID
	capability, target string
	answer             func(in dnsposture.Input) (json.RawMessage, error)
}

func (f *fakeJobs) Ask(_ context.Context, tenantID shared.ID, capability, target string, input any) (json.RawMessage, error) {
	f.tenant, f.capability, f.target = tenantID, capability, target
	return f.answer(input.(dnsposture.Input))
}

// Through a sensor or directly: the same zone gives the same output. The job
// names the organization and one domain.
func TestThroughSensorIsTheSameAsDirect(t *testing.T) {
	ctx, tenant := context.Background(), shared.NewID()
	for _, z := range zones.All() {
		t.Run(z.Name, func(t *testing.T) {
			want, err := Direct{DNS: &zones.Asker{Zone: z}}.Collect(ctx, tenant, z.Input)
			if err != nil {
				t.Fatal(err)
			}
			jobs := &fakeJobs{answer: func(in dnsposture.Input) (json.RawMessage, error) {
				out, err := dnsposture.Collect(ctx, &zones.Asker{Zone: z}, in, dnsposture.Options{})
				if err != nil {
					return nil, err
				}
				return json.Marshal(out)
			}}
			got, err := ThroughSensor{Jobs: jobs}.Collect(ctx, tenant, z.Input)
			if err != nil {
				t.Fatal(err)
			}
			a, _ := json.Marshal(want)
			b, _ := json.Marshal(got)
			if !reflect.DeepEqual(a, b) {
				t.Fatalf("got  %s\nwant %s", b, a)
			}
			if jobs.tenant != tenant || jobs.capability != dnsposture.Capability || jobs.target != want.Domain {
				t.Fatalf("job %+v", jobs)
			}
		})
	}
}

// SECURITY: the sensor is not trusted. Answers to questions the job does not
// ask are dropped, and an answer that is not one is an error.
func TestThroughSensorChecksTheAnswer(t *testing.T) {
	ctx := context.Background()
	in := dnsposture.Input{Domain: "example.com", Names: []string{"example.com"}, Sets: []dnsposture.Set{dnsposture.SetDelegation}}
	forged := dnsposture.Output{Domain: "example.com", Sets: []dnsposture.SetStatus{{Set: dnsposture.SetDelegation, Complete: true}}, Answers: []dnsposture.Answer{
		answered("example.com", "A", "NXDOMAIN"), answered("example.com", "NS", "NXDOMAIN"), answered("victim.example.org", "A", "NXDOMAIN"),
	}}
	b, _ := json.Marshal(forged)
	out, err := ThroughSensor{Jobs: &fakeJobs{answer: func(dnsposture.Input) (json.RawMessage, error) { return b, nil }}}.Collect(ctx, shared.NewID(), in)
	if err != nil || slices.ContainsFunc(out.Answers, func(a dnsposture.Answer) bool { return a.Name == "victim.example.org" }) || len(out.Answers) != 2 {
		t.Fatalf("%+v %v", out.Answers, err)
	}
	other := forged
	other.Domain = "example.org"
	bad, _ := json.Marshal(other)
	for name, raw := range map[string]json.RawMessage{"another domain": bad, "not an output": json.RawMessage(`{"records":[]}`), "not JSON": json.RawMessage(`x`), "nothing": nil} {
		if _, err := (ThroughSensor{Jobs: &fakeJobs{answer: func(dnsposture.Input) (json.RawMessage, error) { return raw, nil }}}).Collect(ctx, shared.NewID(), in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	gone := errors.New("no sensor")
	if _, err := (ThroughSensor{Jobs: &fakeJobs{answer: func(dnsposture.Input) (json.RawMessage, error) { return nil, gone }}}).Collect(ctx, shared.NewID(), in); !errors.Is(err, gone) {
		t.Errorf("err %v", err)
	}
}

// SECURITY: a name of an internal zone never becomes a job for a shared
// sensor. Its resolver belongs to the operator of the installation, and its
// answers would tell an organization about somebody else's network. The check
// says why it was not made and keeps what it knew.
func TestInternalNamesNeverReachASharedSensor(t *testing.T) {
	jobs := &fakeJobs{answer: func(dnsposture.Input) (json.RawMessage, error) { return nil, errors.New("asked") }}
	for _, d := range []string{"corp.lan", "corp.internal", "ad.corp", "printer.home", "co.uk"} {
		in := dnsposture.Input{Domain: d, Sets: []dnsposture.Set{dnsposture.SetDelegation}}
		if _, err := (ThroughSensor{Jobs: jobs}).Collect(context.Background(), shared.NewID(), in); !errors.Is(err, ErrInternalDomain) {
			t.Errorf("%s: %v", d, err)
		}
	}
	name := Target{AssetID: shared.NewID(), Name: "db.corp.lan"}
	store := newMemStore(name)
	res, err := NewService(ThroughSensor{Jobs: jobs}, store, store, logger.NewNop()).MonitorTenant(context.Background(), shared.NewID())
	k := name.AssetID.String() + "|dangling"
	if err != nil || res.Unknown != 1 || store.states[k] != OutcomeUnknown || store.errs[k] != ErrInternalDomain.Error() {
		t.Fatalf("%+v %v state %q error %q", res, err, store.states[k], store.errs[k])
	}
	if jobs.target != "" {
		t.Fatalf("a job was made for %s", jobs.target)
	}
}
