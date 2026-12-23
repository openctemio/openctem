package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/pkg/domain/permission"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// The personal email notice in the session: only somebody who may decide is
// told that a decision is due, nobody is told the setting, and nothing is read
// for anybody else.
func TestBootstrap_WorkEmailNotice(t *testing.T) {
	const field = `"work_email_notice":true`
	write := []string{permission.SettingsWrite.String()}
	for _, c := range []struct {
		name       string
		admin      bool
		perms      []string
		due        bool
		err        error
		read, show bool
	}{
		{name: "an administrator, not decided", admin: true, due: true, read: true, show: true},
		{name: "an administrator, decided", admin: true, read: true},
		{name: "a member", due: true},
		{name: "a member with settings:write", perms: write, due: true},
		{name: "the read fails", admin: true, due: true, err: errors.New("down"), read: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			var asked []shared.ID
			var logged bytes.Buffer
			h := (&BootstrapHandler{logger: logger.New(logger.Config{Level: "warn", Format: "json", Output: &logged})}).WithSession(BootstrapSession{
				WorkEmailNotice: func(_ context.Context, tenantID shared.ID) (bool, error) {
					asked = append(asked, tenantID)
					return c.due, c.err
				},
				EmailDelivery: func() bool { return true },
			})
			resp := withModules()
			h.addSession(bsRequest(t, bsUserEntity(t, bsUser), c.perms, c.admin), resp, bsTenant, bsUser)
			b, err := json.Marshal(resp)
			if err != nil {
				t.Fatal(err)
			}
			body := string(b)
			if got := strings.Contains(body, field); got != c.show {
				t.Errorf("the notice is in the answer: %v, want %v: %s", got, c.show, body)
			}
			// The rest of the session still comes, and never the setting.
			if !strings.Contains(body, `"email_delivery":true`) {
				t.Errorf("the session is incomplete: %s", body)
			}
			if rest := strings.ReplaceAll(body, field, ""); strings.Contains(rest, "work_email") || strings.Contains(rest, `"since"`) || strings.Contains(rest, `"enabled"`) {
				t.Errorf("the answer carries more than the notice: %s", body)
			}
			if got := strings.Contains(logged.String(), "personal email notice unavailable") && strings.Contains(logged.String(), "down"); got != (c.err != nil) {
				t.Errorf("a failed read is in the log: %v, want %v: %s", got, c.err != nil, logged.String())
			}
			if (len(asked) == 1) != c.read || len(asked) > 1 {
				t.Errorf("read %d times, want a read: %v", len(asked), c.read)
			}
			if c.read && len(asked) == 1 && asked[0].String() != bsTenant {
				t.Errorf("read for %s, not the session's organization", asked[0])
			}
		})
	}
}
