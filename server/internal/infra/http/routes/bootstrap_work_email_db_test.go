package routes

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/openctemio/openctem/server/internal/app/accesscontrol"
	moduleapp "github.com/openctemio/openctem/server/internal/app/module"
	"github.com/openctemio/openctem/server/internal/app/workmail"
	"github.com/openctemio/openctem/server/internal/config"
	infrahttp "github.com/openctemio/openctem/server/internal/infra/http"
	"github.com/openctemio/openctem/server/internal/infra/http/handler"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/internal/infra/redis"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// emptyRedis is a cache server that answers a ping and holds nothing, so the
// bootstrap reads everything from the database.
func emptyRedis(t *testing.T) *redis.Client {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	answer := func(c net.Conn) {
		defer func() { _ = c.Close() }()
		r := bufio.NewReader(c)
		for {
			// A command is "*<words>" and then a length and a text line per word.
			head, err := r.ReadString('\n')
			if err != nil {
				return
			}
			words, _ := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(head, "*")))
			name := ""
			for i := range words * 2 {
				line, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if i == 1 {
					name = strings.ToUpper(strings.TrimSpace(line))
				}
			}
			reply := "-ERR not here\r\n"
			switch name {
			case "PING":
				reply = "+PONG\r\n"
			case "GET":
				reply = "$-1\r\n"
			}
			if _, err := c.Write([]byte(reply)); err != nil {
				return
			}
		}
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go answer(c)
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	c, err := redis.New(&config.RedisConfig{Host: "127.0.0.1", Port: port, PoolSize: 2,
		DialTimeout: 2 * time.Second, ReadTimeout: 2 * time.Second, WriteTimeout: 2 * time.Second}, logger.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// The shell's personal email notice over the real route: it follows the
// organization of the session and nobody else's, goes with the first answer
// after the decision, and is never answered from a cache.
func TestBootstrap_WorkEmailNotice_DB(t *testing.T) {
	h := newDSHarness(t)
	db, log := &postgres.DB{DB: h.db}, logger.NewNop()
	other := shared.NewID()
	h.exec(`INSERT INTO tenants (id, name, slug) VALUES ($1, 'other', $2)`, other.String(), "wb-"+other.String())
	h.exec(`INSERT INTO tenant_members (user_id, tenant_id, role) VALUES ($1, $2, 'owner')`, h.owner.String(), other.String())
	// Both are from before the upgrade; the first one decided long ago.
	h.exec(`DELETE FROM work_email_settings WHERE tenant_id IN ($1, $2)`, h.tenant.String(), other.String())
	mail := workmail.NewService(postgres.NewWorkMailRepository(db), nil, nil, log)
	if err := mail.DismissNotice(context.Background(), h.tenant, h.owner); err != nil {
		t.Fatal(err)
	}

	cache := emptyRedis(t)
	version := accesscontrol.NewPermissionVersionService(cache, log)
	perms, err := accesscontrol.NewPermissionCacheService(cache, postgres.NewRoleRepository(db), version, log)
	if err != nil {
		t.Fatal(err)
	}
	boot := handler.NewBootstrapHandler(perms, version, moduleapp.NewModuleService(postgres.NewModuleRepository(db), log), nil, log).
		WithSession(handler.BootstrapSession{WorkEmailNotice: mail.NoticeDue})
	router := infrahttp.NewChiRouter()
	registerBootstrapRoutes(router, boot, h.dsAuth, nil)
	registerWorkEmailSettingsRoutes(router, handler.NewWorkEmailSettingsHandler(mail, log), h.dsAuth, nil)
	srv := httptest.NewServer(router.(interface{ Handler() http.Handler }).Handler())
	t.Cleanup(srv.Close)

	do := func(method, path, body string, org, user shared.ID, admin bool) *http.Response {
		t.Helper()
		req, _ := http.NewRequestWithContext(context.Background(), method, srv.URL+path, strings.NewReader(body))
		req.Header.Set("X-Test-Tenant", org.String())
		req.Header.Set("X-Test-User", user.String())
		if admin {
			req.Header.Set("X-Test-Admin", "1")
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}
	check := func(when string, org, user shared.ID, admin, want bool) {
		t.Helper()
		resp := do(http.MethodGet, "/api/v1/me/bootstrap/", "", org, user, admin)
		var body map[string]json.RawMessage
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("%s: %d (%v)", when, resp.StatusCode, err)
		}
		got, sent := body["work_email_notice"]
		if sent != want || (sent && string(got) != "true") {
			t.Errorf("%s: notice %s (sent %v), want %v", when, got, sent, want)
		}
		if cc := resp.Header.Get("Cache-Control"); !strings.Contains(cc, "no-store") || resp.Header.Get("ETag") != "" {
			t.Errorf("%s: a kept answer could bring the notice back: Cache-Control %q, ETag %q", when, cc, resp.Header.Get("ETag"))
		}
	}

	check("the organization that decided", h.tenant, h.owner, true, false)
	check("the same person in the other organization", other, h.owner, true, true)
	check("back in the first one", h.tenant, h.owner, true, false)
	check("a member of the undecided organization", other, h.memberA, false, false)
	if resp := do(http.MethodPut, "/api/v1/organization/settings/work-email/", `{"dismiss_notice":true}`, other, h.owner, true); resp.StatusCode != http.StatusOK {
		t.Fatalf("decide: %d", resp.StatusCode)
	}
	check("right after the decision", other, h.owner, true, false)
}
