package ingest

import (
	"context"
	"fmt"
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/asset"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// askedRepo records the addresses it is asked for and knows none of them.
type askedRepo struct {
	CorrelationRepo
	asked []string
}

func (r *askedRepo) FindByIPs(_ context.Context, _ shared.ID, ips []string) (map[string][]*asset.Asset, error) {
	r.asked = append(r.asked, ips...)
	return nil, nil
}

func (r *askedRepo) FindNetworkDevicesByIPs(_ context.Context, _ shared.ID, ips []string) (map[string][]*asset.Asset, error) {
	r.asked = append(r.asked, ips...)
	return nil, nil
}

// Hosts and network devices are looked up only by addresses that identify a
// machine. The limit on addresses per host still counts all of them.
func TestCorrelate_AddressesThatIdentifyNobody(t *testing.T) {
	many := []any{"10.0.0.5"}
	for i := range DefaultMaxIPsPerAsset {
		many = append(many, fmt.Sprintf("127.0.0.%d", i+1))
	}
	for _, c := range []struct {
		name string
		host string
		ips  []any
		want []string
	}{
		{"nobody's addresses only", "a.example.com", []any{"127.0.0.1", "169.254.10.20", "fe80::1", "100.64.0.5"}, nil},
		{"beside an own address", "a.example.com", []any{"127.0.0.1", "10.0.0.5", "fe80::1"}, []string{"10.0.0.5"}},
		{"a bridge range alone says nothing", "a.example.com", []any{"172.17.0.1"}, []string{"172.17.0.1"}},
		{"named by such an address", "169.254.10.20", nil, nil},
		{"over the limit", "a.example.com", many, nil},
	} {
		props := map[string]any{"ip_addresses": c.ips}
		for kind, find := range map[string]func(*AssetCorrelator) (*CorrelationResult, error){
			"host": func(a *AssetCorrelator) (*CorrelationResult, error) {
				return a.CorrelateHost(context.Background(), shared.NewID(), c.host, props)
			},
			"device": func(a *AssetCorrelator) (*CorrelationResult, error) {
				return a.CorrelateNetworkDevice(context.Background(), shared.NewID(), c.host, props, CorrelationConfig{})
			},
		} {
			repo := &askedRepo{}
			res, err := find(NewAssetCorrelator(repo, logger.NewNop(), CorrelationConfig{}))
			if err != nil || res == nil || res.Matched != nil {
				t.Fatalf("%s, %s: %+v, %v", c.name, kind, res, err)
			}
			if !slices.Equal(repo.asked, c.want) {
				t.Errorf("%s, %s: looked up %v, want %v", c.name, kind, repo.asked, c.want)
			}
		}
	}
}
