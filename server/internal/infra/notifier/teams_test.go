package notifier

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/require"
)

// An incoming webhook answers 200; a Workflows webhook answers 202. Both
// delivered the message: read as a failure, it is sent again.
func TestTeamsSend_Status(t *testing.T) {
	for status, delivered := range map[int]bool{
		http.StatusOK:                  true,
		http.StatusAccepted:            true,
		http.StatusFound:               false,
		http.StatusBadRequest:          false,
		http.StatusTooManyRequests:     false,
		http.StatusInternalServerError: false,
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(status)
			}))
			defer srv.Close()
			c, err := NewTeamsClient(Config{WebhookURL: srv.URL})
			require.NoError(t, err)
			c.httpClient = srv.Client()

			res, err := c.Send(context.Background(), Message{Title: "t", Body: "b"})
			require.NoError(t, err)
			require.Equal(t, delivered, res.Success, res.Error)
		})
	}
}
