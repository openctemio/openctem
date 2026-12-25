package server

import (
	"context"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/apikey"
	"github.com/openctemio/openctem/server/pkg/domain/permission"
)

// Over the server as it starts: the command list, the run list, the lookup
// and a sensor's timeline show each reader, signed in or with an API key, the
// tasks about a pentest finding that the same reader may open by id. A key is
// its holder without administrator rights and with a limited data scope, so
// the run list and the lookup leave out every run about a finding for it.
func TestCampaignLists_ShowWhatTheReaderMayOpen_DB(t *testing.T) {
	h := newXOStack(t)
	tid := h.tenantA.String()
	h.t.Cleanup(func() {
		for _, table := range []string{"scan_run_logs", "scan_runs", "finding_retests", "commands"} {
			_, _ = h.db.ExecContext(context.Background(), `DELETE FROM `+table+` WHERE tenant_id = $1`, tid)
		}
	})
	asset, campaign, sensorID := h.seedAsset(h.tenantA), h.uid(), h.uid()
	h.exec(`INSERT INTO pentest_campaigns (id, tenant_id, name) VALUES ($1, $2, 'engagement')`, campaign, tid)
	h.exec(`INSERT INTO sensors (id, tenant_id, name, type, status, health, execution_mode, api_key_hash, api_key_prefix)
		VALUES ($1, $2, $3, 'worker', 'active', 'unknown', 'standalone', $4, 'rda_test')`, sensorID, tid, "s-"+sensorID[:8], "hash-"+sensorID)

	type task struct{ name, check, validate, run, host string }
	tasksOf := func(name, source string, camp any) task {
		finding := h.uid()
		h.exec(`INSERT INTO findings (id, tenant_id, asset_id, source, tool_name, message, severity, fingerprint, status, pentest_campaign_id)
			VALUES ($1::uuid, $2, $3, $4, 't', 'm', 'high', $1::text, 'in_review', $5)`, finding, tid, asset, source, camp)
		command := func(kind string) string {
			id := h.uid()
			h.exec(`INSERT INTO commands (id, tenant_id, sensor_id, type, payload, status, error_message, acknowledged_at, completed_at)
				VALUES ($1, $2, $3, $4, jsonb_build_object('scanner', 'nuclei', 'finding_id', $5::text), 'failed', $6, now() - interval '2 hours', now() - interval '1 hour')`,
				id, tid, sensorID, kind, finding, "ERROR-"+id)
			return id
		}
		x := task{name: name, check: command("scan"), validate: command("validate"), run: h.uid(), host: "h" + finding[24:] + ".example.com"}
		h.exec(`INSERT INTO finding_retests (id, tenant_id, finding_id, trigger, prior_status, template_id, target, deadline_at, check_command_id)
			VALUES ($1, $2, $3, 'manual', 'confirmed', 'tpl', 'https://a.example.com', now() + interval '1 hour', $4)`, h.uid(), tid, finding, x.check)
		h.exec(`INSERT INTO scan_runs (id, tenant_id, kind, subject, trigger_type, status)
			VALUES ($1, $2, 'retest', jsonb_build_object('finding_id', $3::text), 'manual', 'completed')`, x.run, tid, finding)
		h.exec(`INSERT INTO scan_run_logs (tenant_id, command_id, sensor_id, about_finding, tool, egress_via, hosts_total, completed_at)
			VALUES ($1, $2, $3, TRUE, 'nuclei', 'direct', 1, now() - interval '1 hour')`, tid, x.check, sensorID)
		h.exec(`INSERT INTO scan_run_log_hosts (tenant_id, command_id, host, requests, first_at, last_at)
			VALUES ($1, $2, $3, 1, now() - interval '2 hours', now() - interval '1 hour')`, tid, x.check, x.host)
		return x
	}
	ordinary, pentest := tasksOf("ordinary finding", "dast", nil), tasksOf("pentest finding", "pentest", campaign)

	perms := []string{permission.CommandsRead.String(), permission.ScansRead.String(), permission.FindingsRead.String(), permission.SensorsRead.String()}
	userOf := func(token string) string {
		claims, err := h.gen.ValidateToken(token)
		if err != nil {
			t.Fatal(err)
		}
		return claims.UserID
	}
	key := func(user string) string {
		res, err := h.services.APIKey.Create(context.Background(), apikey.CreateInput{TenantID: tid, UserID: user, Name: "k-" + h.uid()[24:], Scopes: perms, ExpiresInDays: 7, CreatedBy: user})
		if err != nil {
			t.Fatalf("create a key: %v", err)
		}
		return res.Plaintext
	}
	member, tester := h.memberToken(perms...), h.memberToken(perms...)
	h.exec(`INSERT INTO pentest_campaign_members (tenant_id, campaign_id, user_id, role) VALUES ($1, $2, $3, 'tester')`, tid, campaign, userOf(tester))
	// Full data access does not reach a key: it reads the assets its holder
	// was given.
	for _, holder := range []string{h.userA.String(), userOf(member), userOf(tester)} {
		h.exec(`INSERT INTO user_accessible_assets (user_id, tenant_id, asset_id, ownership_type) VALUES ($1, $2, $3, 'secondary')`, holder, tid, asset)
	}

	for _, who := range []struct {
		name, token string
		reads       bool // the pentest finding
		key         bool
	}{
		{"administrator", h.tokenA, true, false},
		{"member on the campaign", tester, true, false},
		{"member outside the campaign", member, false, false},
		{"key of an administrator outside the campaign", key(h.userA.String()), false, true},
		{"key of a member on the campaign", key(userOf(tester)), true, true},
		{"key of a member outside the campaign", key(userOf(member)), false, true},
	} {
		t.Run(who.name, func(t *testing.T) {
			get := func(path string) (int, string) { return h.call(who.token, http.MethodGet, "/api/v1"+path, "") }
			list := func(path string) ([]string, int) {
				t.Helper()
				code, body := get(path)
				var page struct {
					Data []struct {
						ID string `json:"id"`
					} `json:"data"`
					Total int `json:"total"`
				}
				if err := json.Unmarshal([]byte(body), &page); code != http.StatusOK || err != nil {
					t.Fatalf("%s: %d %v %.300s", path, code, err, body)
				}
				ids := make([]string, 0, len(page.Data))
				for _, x := range page.Data {
					ids = append(ids, x.ID)
				}
				return ids, page.Total
			}
			commands, commandTotal := list("/commands?per_page=100")
			runs, runTotal := list("/scan-runs/?per_page=100")
			code, timeline := get("/sensors/" + sensorID + "/activity?limit=100")
			if code != http.StatusOK {
				t.Fatalf("timeline: %d %.300s", code, timeline)
			}
			wantCommands, wantRuns := 0, 0
			for _, x := range []task{ordinary, pentest} {
				reads := x.name == ordinary.name || who.reads
				listed := reads && !who.key
				if reads {
					wantCommands += 2
				}
				if listed {
					wantRuns++
				}
				for _, id := range []string{x.check, x.validate} {
					if code, body := get("/commands/" + id + "/logs"); (code == http.StatusOK) != reads {
						t.Errorf("%s: a command by id: %d %.200s, want it opened = %v", x.name, code, body, reads)
					}
					if slices.Contains(commands, id) != reads {
						t.Errorf("%s: command listed = %v, want %v", x.name, !reads, reads)
					}
					if strings.Contains(timeline, id) != reads {
						t.Errorf("%s: job in the sensor's timeline = %v, want %v", x.name, !reads, reads)
					}
				}
				if code, body := get("/scan-runs/" + x.run); (code == http.StatusOK) != reads {
					t.Errorf("%s: a run by id: %d %.200s, want it opened = %v", x.name, code, body, reads)
				}
				if slices.Contains(runs, x.run) != listed {
					t.Errorf("%s: run listed = %v, want %v", x.name, !listed, listed)
				}
				if code, body := get("/scan-runs/lookup?q=" + x.host); code != http.StatusOK || strings.Contains(body, x.check) != listed ||
					strings.Contains(body, `"answer":"no"`) {
					t.Errorf("%s: lookup of its host: %d %.300s, want its task shown = %v and never no", x.name, code, body, listed)
				}
			}
			if commandTotal != wantCommands || runTotal != wantRuns {
				t.Errorf("totals: %d commands and %d runs, want %d and %d", commandTotal, runTotal, wantCommands, wantRuns)
			}
		})
	}
}
