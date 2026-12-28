package postgres

import (
	"slices"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/sensor"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// Pages of a timeline for a person outside a campaign, however many of its jobs
// lie between two they may see: together they show each other job once, in order.
func TestSensorActivity_PagesLeaveOutHiddenJobs_DB(t *testing.T) {
	f := newRunTasksFixture(t)
	repo := NewSensorEventRepository(&DB{DB: f.db})
	edge := f.sensor(t, f.tenant, "edge")
	campaign, asset := shared.NewID().String(), shared.NewID().String()
	for _, x := range []struct {
		q    string
		args []any
	}{
		{`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'engagement')`, []any{campaign, f.tenant.String()}},
		{`INSERT INTO assets (id, tenant_id, name, asset_type) VALUES ($1, $2, 'pentested.example.net', 'subdomain')`, []any{asset, f.tenant.String()}},
		{`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, pentest_campaign_id)
			SELECT md5($1::text || g)::uuid, $1::uuid, $2, 'pentest', 't', 'm', 'high', md5($1::text || g), 'in_review', $3 FROM generate_series(1, 40) g`,
			[]any{f.tenant.String(), asset, campaign}},
		// Jobs 3 to 25 and every third later one check a finding of the campaign.
		{`INSERT INTO commands (id, tenant_id, sensor_id, type, status, payload, created_at, acknowledged_at, completed_at)
			SELECT gen_random_uuid(), $1::uuid, $2, 'validate', 'completed',
			       CASE WHEN g BETWEEN 3 AND 25 OR g > 25 AND g % 3 = 0 THEN jsonb_build_object('finding_id', md5($1::text || g)::uuid) ELSE '{}' END,
			       now() - g * interval '1 minute', now() - g * interval '1 minute', now() - g * interval '1 minute' + interval '10 seconds'
			  FROM generate_series(1, 40) g`, []any{f.tenant.String(), edge.String()}},
	} {
		if _, err := f.db.ExecContext(f.ctx, x.q, x.args...); err != nil {
			t.Fatal(err)
		}
	}
	nobody := shared.NewID()
	walk := func(limit int, reader *shared.ID) (keys []string) {
		t.Helper()
		q := sensor.ActivityQuery{TenantID: f.tenant, SensorID: edge, Categories: []sensor.ActivityCategory{sensor.CategoryJobs}, Limit: limit, CampaignReader: reader}
		for range 200 {
			items, err := repo.ListActivity(f.ctx, q)
			if err != nil || len(items) > limit+1 {
				t.Fatal(len(items), err)
			}
			for _, it := range items[:min(limit, len(items))] {
				keys = append(keys, it.Key)
			}
			if len(items) <= limit {
				return keys
			}
			q.After = &sensor.ActivityCursor{At: items[limit-1].At, Key: items[limit-1].Key}
		}
		t.Fatal("the pages do not end")
		return nil
	}
	if all := walk(100, nil); len(all) != 80 {
		t.Fatalf("%d items in all", len(all))
	}
	page, err := repo.activityPage(f.ctx, sensor.ActivityQuery{TenantID: f.tenant, SensorID: edge,
		Categories: []sensor.ActivityCategory{sensor.CategoryJobs}, Limit: 100, CampaignReader: &nobody}, true)
	if err != nil || len(page) != 2*(40-23-5) {
		t.Fatalf("%d items for somebody outside the campaign, %v", len(page), err)
	}
	want := []string{}
	for _, it := range page {
		want = append(want, it.Key)
	}
	for _, limit := range []int{1, 2, 3, 7, 23, 24, 100} {
		if got := walk(limit, &nobody); !slices.Equal(got, want) {
			t.Errorf("pages of %d: %d items, want %d:\n got %v\nwant %v", limit, len(got), len(want), got, want)
		}
	}
}
