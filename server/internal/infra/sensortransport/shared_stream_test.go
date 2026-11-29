package sensortransport

import (
	"context"
	"testing"
	"time"

	"connectrpc.com/connect"

	sensorapp "github.com/openctemio/openctem/server/internal/app/sensor"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	sensordom "github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
	sensorv3 "github.com/openctemio/openctem/server/pkg/sensorproto/v3"
)

func sharedSensor() sensorapp.SensorIdentity {
	return sensorapp.SensorIdentity{Sensor: &sensordom.Sensor{ID: shared.NewID(), Scope: sensordom.ScopeInstance}}
}

// A shared sensor (no tenant) opening the control stream over HTTPS is
// refused with PermissionDenied (RFC-059 T11), never a server error.
func TestSubscribe_SharedSensorIsRefusedOverHTTPS(t *testing.T) {
	s := NewServer(Config{}, nil, logger.NewNop())
	hints := &countingHints{}
	s.Attach(&fakeV2{status: 200}, hints, sameAuth{})
	id := sharedSensor()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := serve(t, s, &id).Subscribe(ctx, connect.NewRequest(&sensorv3.SubscribeRequest{}))
	if err == nil {
		defer func() { _ = st.Close() }()
		if st.Receive() {
			t.Fatal("a shared sensor got a doorbell")
		}
		err = st.Err()
	}
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("shared sensor: %v, want PermissionDenied", err)
	}
	if hints.n.Load() != 0 {
		t.Fatal("a refused stream read the doorbell")
	}
	if s.hub.Streams() != 0 {
		t.Fatalf("a refused stream holds a hub slot: %d", s.hub.Streams())
	}
}

// Subscribe itself refuses a tenant-less identity, so a change to the
// interceptor order cannot turn it into a nil dereference.
func TestSubscribe_SharedSensorRefusedWithoutTheInterceptor(t *testing.T) {
	s := NewServer(Config{}, nil, logger.NewNop())
	s.Attach(&fakeV2{status: 200}, &countingHints{}, sameAuth{})
	ctx := handler.WithSensorIdentity(context.Background(), sharedSensor())

	err := s.Subscribe(ctx, connect.NewRequest(&sensorv3.SubscribeRequest{}), nil)
	if connect.CodeOf(err) != connect.CodePermissionDenied {
		t.Fatalf("direct call: %v, want PermissionDenied", err)
	}
}
