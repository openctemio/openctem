package server

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/adminnotice"
	"github.com/openctemio/openctem/server/internal/app/auth"
	"github.com/openctemio/openctem/server/internal/app/platformemail"
	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/internal/infra/postgres"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/platformsetting"
	"github.com/openctemio/openctem/server/pkg/logger"
)

// oneSetting is a settings store with one row, or none.
type oneSetting struct {
	platformsetting.Repository
	row *platformsetting.State
}

func (o *oneSetting) Get(context.Context, string) (platformsetting.State, error) {
	if o.row == nil {
		return platformsetting.State{}, platformsetting.ErrNotFound
	}
	return *o.row, nil
}

func (o *oneSetting) CreateIfAbsent(_ context.Context, _ string, s platformsetting.State) (bool, error) {
	if o.row != nil {
		return false, nil
	}
	o.row = &s
	return true, nil
}

// Whenever the mail sender can send, alerts go out by e-mail: with settings
// stored by bootstrap-admin on the first start, with settings saved in the
// console, and not without any.
func TestAlertsGoByMailWheneverTheSenderCanSend(t *testing.T) {
	ctx := context.Background()
	enc, err := crypto.NewCipherFromKey("9f2c4e6a8b0d1f3e5a7c9b1d3f5e7a9c0b2d4f6e8a1c3e5b7d9f0a2c4e6b8d0f", "")
	if err != nil {
		t.Fatal(err)
	}
	password := "synthetic"
	seeded := &oneSetting{}
	in := platformemail.Input{Host: "mail.example.com", Port: 587, Username: "alerts", Password: &password, From: "a@example.com"}
	if ok, err := platformemail.NewService(seeded, enc, nil, nil).Seed(ctx, in); err != nil || !ok {
		t.Fatalf("seed: %v %v", ok, err)
	}
	saved := func(v map[string]any) *oneSetting {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		return &oneSetting{row: &platformsetting.State{Value: raw, Version: 1}}
	}
	for name, c := range map[string]struct {
		store *oneSetting
		on    bool
	}{
		"nothing stored":       {&oneSetting{}, false},
		"seeded":               {seeded, true},
		"saved, no password":   {saved(map[string]any{"enabled": true, "host": "192.0.2.1", "port": 25, "from": "a@example.com"}), true},
		"saved and turned off": {saved(map[string]any{"host": "192.0.2.1", "port": 25, "from": "a@example.com"}), false},
	} {
		settings := platformemail.NewService(c.store, enc, nil, nil)
		sender := auth.NewEmailService(settings.Sender(), config.SMTPConfig{}, "OpenCTEM", logger.NewNop())
		st, err := systemMailer{admins: adminList{list: oneAdmin(t)}, email: sender, settings: settings}.Status(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if sender.IsConfigured() != c.on || st.On != c.on {
			t.Errorf("%s: the sender can send: %v, alerts go by e-mail: %v, want %v", name, sender.IsConfigured(), st.On, c.on)
		}
	}
}

// A sender without the settings service is no e-mail destination, and an alert
// does not stop the server.
func TestAlertDestinationsWithoutEmailSettings(t *testing.T) {
	s := &Services{Email: auth.NewEmailService(configuredSender{on: true}, config.SMTPConfig{}, "OpenCTEM", logger.NewNop())}
	s.initAlertDestinations(&config.Config{}, &Repositories{Admin: &postgres.AdminRepository{}, PlatformSetting: &postgres.PlatformSettingRepository{}}, logger.NewNop())
	if err := adminDeliverer(s).DeliverAdmins(context.Background(), "s", "b"); !errors.Is(err, adminnotice.ErrNoChannel) {
		t.Fatalf("got %v", err)
	}
}
