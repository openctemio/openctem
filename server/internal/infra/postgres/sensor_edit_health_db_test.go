package postgres

import (
	"context"
	"encoding/json"
	"net"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/pkg/domain/sensor"
)

// An administrator's edit that read the sensor before its last heartbeat or
// the health ladder changed it must not write the old health and time back.
// Disabling and revoking still take the sensor offline.
func TestSensorUpdate_LeavesHealthAndLastSeenAlone(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := &SensorRepository{db: &DB{DB: db}}
	tenantID := seedTestTenant(ctx, t, db)

	for _, c := range []struct {
		name    string
		now     string // the stored health when the edit is saved
		edit    func(*sensor.Sensor)
		want    string
		updated func(*sensor.Sensor) bool
	}{
		{"rename, offline since", "offline", func(a *sensor.Sensor) { a.Name = "renamed-1" }, "offline",
			func(a *sensor.Sensor) bool { return a.Name == "renamed-1" }},
		{"rename, in error since", "error", func(a *sensor.Sensor) { a.Name = "renamed-2" }, "error",
			func(a *sensor.Sensor) bool { return a.Name == "renamed-2" }},
		{"activate, late since", "late", func(a *sensor.Sensor) { a.Activate() }, "late",
			func(a *sensor.Sensor) bool { return a.Status == sensor.SensorStatusActive }},
		{"disable", "online", func(a *sensor.Sensor) { a.Disable("maintenance") }, "offline",
			func(a *sensor.Sensor) bool { return a.Status == sensor.SensorStatusDisabled }},
		{"revoke", "online", func(a *sensor.Sensor) { a.Revoke("lost host") }, "offline",
			func(a *sensor.Sensor) bool { return a.Status == sensor.SensorStatusRevoked }},
	} {
		t.Run(c.name, func(t *testing.T) {
			id := seedSensor(ctx, t, db, tenantID, "online", nil, "nuclei", 0)
			edited, err := repo.GetByID(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			seen := time.Now().Add(-time.Second).UTC().Truncate(time.Millisecond)
			if _, err := db.ExecContext(ctx, `UPDATE sensors SET health = $2, last_seen_at = $3 WHERE id = $1`, id.String(), c.now, seen); err != nil {
				t.Fatal(err)
			}
			c.edit(edited)
			if err := repo.Update(ctx, edited); err != nil {
				t.Fatal(err)
			}
			got, err := repo.GetByID(ctx, id)
			if err != nil {
				t.Fatal(err)
			}
			if string(got.Health) != c.want {
				t.Errorf("health %s, want %s", got.Health, c.want)
			}
			if got.LastSeenAt == nil || !got.LastSeenAt.Equal(seen) {
				t.Errorf("last seen %v, want %v", got.LastSeenAt, seen)
			}
			if !c.updated(got) {
				t.Errorf("the edit is not stored: %+v", got)
			}
		})
	}
}

// sensorEditColumns is all an administrator's edit may change. A column the
// sensor reports or the platform counts never belongs here: the edit would
// put back the value it read before.
var sensorEditColumns = []string{
	"capabilities", "config", "description", "execution_mode",
	"health", // offline when the edit disables or revokes
	"labels", "max_concurrent_jobs", "metadata", "name", "status", "status_message", "type", "updated_at",
}

// Every field of the sensor differs from the stored row; the edit may store
// only sensorEditColumns. A new field is filled by reflection, so a column
// for it cannot slip into the edit unseen.
func TestSensorUpdate_WritesOnlyWhatAnAdministratorMayChange(t *testing.T) {
	db := openSensorDB(t)
	ctx := context.Background()
	repo := &SensorRepository{db: &DB{DB: db}}
	id := seedSensor(ctx, t, db, seedTestTenant(ctx, t, db), "online", nil, "nuclei", 0)

	row := func() map[string]any {
		t.Helper()
		var raw []byte
		if err := db.QueryRowContext(ctx, `SELECT to_jsonb(s) FROM sensors s WHERE id = $1`, id.String()).Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var m map[string]any
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	a, err := repo.GetByID(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	before := row()
	fillSensor(a)
	a.Type, a.ExecutionMode, a.Status = sensor.SensorTypeCollector, sensor.ExecutionModeStandalone, sensor.SensorStatusDisabled
	a.Health = sensor.SensorHealthError // a value the table takes, so that the comparison below decides
	if before["type"] == string(a.Type) || before["execution_mode"] == string(a.ExecutionMode) {
		t.Fatalf("the seeded sensor already has the type or mode of the edit: %v, %v", before["type"], before["execution_mode"])
	}
	if err := repo.Update(ctx, a); err != nil {
		t.Fatal(err)
	}
	after := row()

	generated := queryStrings(t, db, `SELECT column_name FROM information_schema.columns
		WHERE table_name = 'sensors' AND table_schema = current_schema() AND is_generated = 'ALWAYS'`)
	var changed []string
	for col, v := range after {
		if !slices.Contains(generated, col) && !reflect.DeepEqual(v, before[col]) {
			changed = append(changed, col)
		}
	}
	slices.Sort(changed)
	if !slices.Equal(changed, sensorEditColumns) {
		t.Errorf("an edit changed %v\nwant exactly %v", changed, sensorEditColumns)
	}
}

// fillSensor gives every exported field of a but its identity another value.
func fillSensor(a *sensor.Sensor) {
	now := time.Now().Add(-time.Minute).UTC()
	v := reflect.ValueOf(a).Elem()
	for i := range v.NumField() {
		f := v.Field(i)
		if name := v.Type().Field(i).Name; !f.CanSet() || name == "ID" || name == "TenantID" || name == "Scope" {
			continue
		}
		switch f.Interface().(type) {
		case time.Time:
			f.Set(reflect.ValueOf(now))
			continue
		case *time.Time:
			f.Set(reflect.ValueOf(&now))
			continue
		case net.IP:
			f.Set(reflect.ValueOf(net.ParseIP("203.0.113.77")))
			continue
		case []string:
			f.Set(reflect.ValueOf([]string{"edited"}))
			continue
		case map[string]any:
			f.Set(reflect.ValueOf(map[string]any{"edited": true}))
			continue
		}
		switch f.Kind() {
		case reflect.String:
			f.SetString("edited")
		case reflect.Bool:
			f.SetBool(!f.Bool())
		case reflect.Int, reflect.Int32, reflect.Int64:
			f.SetInt(f.Int() + 3)
		case reflect.Float32, reflect.Float64:
			f.SetFloat(f.Float() + 3)
		case reflect.Pointer:
			f.Set(reflect.New(f.Type().Elem()))
		default: // other structs, slices and maps are no single column of the edit
		}
	}
}
