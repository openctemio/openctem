package handler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/openctemio/openctem/server/internal/app/platformai"
	"github.com/openctemio/openctem/server/internal/infra/llm"
	"github.com/openctemio/openctem/server/pkg/httpsec"
)

// The console says which thing is wrong and what to do, with a code its page
// translates, and never what the other side wrote.
func TestPlatformAITest_SaysWhatIsWrong(t *testing.T) {
	const theirs = "db-7.corp.example"
	h, _ := aiHandler(t, &fakeGate{})
	if rec := aiPut(t, h, `{"enabled":true,"provider":"openai_compatible","base_url":"https://93.184.216.34","model":"m","api_key":"sk-fake-0123456789","reason":"x","version":0}`); rec.Code != http.StatusOK {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	for name, tc := range map[string]struct {
		err  error
		code string
	}{
		"key":         {llm.ErrAuthFailed, llm.ProblemAuthFailed},
		"no /v1":      {llm.ErrWrongAddress, llm.ProblemMissingV1},
		"model":       {llm.ErrModelNotAvailable, llm.ProblemModelNotAvailable},
		"name":        {httpsec.ErrUnresolvable, llm.ProblemNameNotFound},
		"private":     {httpsec.ErrBlockedDestination, llm.ProblemBlockedAddress},
		"certificate": {llm.ErrCertificate, llm.ProblemCertificate},
		"proxy":       {&httpsec.ProxyRefusedError{Status: 403}, llm.ProblemProxy},
		"form":        {llm.ErrInvalidResponse, llm.ProblemInvalidAnswer},
		"unknown":     {errors.New("x"), llm.ProblemOther},
	} {
		t.Run(name, func(t *testing.T) {
			h.AI.SetTester(func(context.Context, platformai.Platform) error { return fmt.Errorf("%s: %w", theirs, tc.err) })
			rec := httptest.NewRecorder()
			h.TestPlatformAI(rec, superAdminRequest(t, http.MethodPost, aiPath+"/test", ""))
			var got struct {
				Code, Message string
				Details       struct{ Problem string }
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if rec.Code != http.StatusBadGateway || got.Code != string(CodeSettingTestFailed) || got.Details.Problem != tc.code || got.Message == "" {
				t.Errorf("%d %s, want %s", rec.Code, rec.Body, tc.code)
			}
			if strings.Contains(rec.Body.String(), theirs) {
				t.Errorf("the other side's text is shown: %s", rec.Body)
			}
		})
	}
}

// No problem is left without a sentence.
func TestPlatformAITest_EveryProblemHasASentence(t *testing.T) {
	texts := map[string]string{}
	for _, p := range llm.Problems {
		text := platformAIProblemText[p]
		if text == "" || texts[text] != "" {
			t.Errorf("%s: %q, also for %q", p, text, texts[text])
		}
		texts[text] = p
	}
}

// A name that does not exist is no rule about addresses.
func TestUpdatePlatformAI_NameNotFound(t *testing.T) {
	h, _ := aiHandler(t, &fakeGate{})
	rec := aiPut(t, h, `{"enabled":true,"provider":"openai_compatible","base_url":"https://gw.invalid/v1","model":"m","reason":"x","version":0}`)
	if body := rec.Body.String(); rec.Code != http.StatusBadRequest || !strings.Contains(body, "was not found") || strings.Contains(body, "not allowed") {
		t.Errorf("%d %s", rec.Code, body)
	}
}

// A private address needs the switch, and the refusal says so.
func TestUpdatePlatformAI_PrivateAddressNamesTheSwitch(t *testing.T) {
	for _, base := range []string{"http://10.0.0.5:8000/v1", "https://10.0.0.5/v1"} {
		h, _ := aiHandler(t, &fakeGate{})
		rec := aiPut(t, h, `{"enabled":true,"provider":"openai_compatible","base_url":"`+base+`","model":"m","reason":"x","version":0}`)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "Allow private addresses") {
			t.Errorf("%s: %d %s", base, rec.Code, rec.Body)
		}
	}
}
