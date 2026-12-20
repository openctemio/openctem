package sensor

// The pairing snippets name the host, not the container, and never point at a
// key that a pairing install does not have; every snippet runs the image
// pinned by digest.

import (
	"strings"
	"testing"
)

func TestTemplates_PairSnippetsReportTheHostName(t *testing.T) {
	for _, dir := range templateSources {
		out := render(t, dir, pairData(t, "K7QM-4ZTD"))
		if !strings.Contains(out.Docker, `--hostname "$(hostname)" \`) {
			t.Errorf("[%s] docker snippet does not pass the host's name:\n%s", dir, out.Docker)
		}
		for _, want := range []string{
			"hostname: ${OPENCTEM_HOST_NAME:-openctem-sensor}",
			`OPENCTEM_HOST_NAME="$(hostname)" docker compose up -d`,
		} {
			if !strings.Contains(out.Compose, want) {
				t.Errorf("[%s] compose snippet lacks %q:\n%s", dir, want, out.Compose)
			}
		}
		for _, want := range []string{"name: SENSOR_NAME", "fieldPath: spec.nodeName"} {
			if !strings.Contains(out.Kubernetes, want) {
				t.Errorf("[%s] kubernetes snippet lacks %q:\n%s", dir, want, out.Kubernetes)
			}
		}
	}
}

func TestTemplates_PairSnippetsHaveNoStaleKeyWording(t *testing.T) {
	for _, dir := range templateSources {
		out := render(t, dir, pairData(t, "K7QM-4ZTD"))
		for name, text := range map[string]string{"docker": out.Docker, "compose": out.Compose, "kubernetes": out.Kubernetes} {
			for _, bad := range []string{"key above", "key in .env", ".env", "Secret above"} {
				if strings.Contains(text, bad) {
					t.Errorf("[%s] %s pairing snippet still says %q:\n%s", dir, name, bad, text)
				}
			}
		}
		// A key install still has a key above and in .env.
		key := render(t, dir, fullData(t))
		if !strings.Contains(key.Docker, "the key above") || !strings.Contains(key.Compose, "the key in .env") {
			t.Errorf("[%s] a key install lost its key wording", dir)
		}
	}
}

func TestTemplates_SnippetsRunTheImagePinnedByDigest(t *testing.T) {
	const ref = "ghcr.io/openctemio/sensor:v0.4.2@sha256:8a5a279d637c5c5b47cefa160aee6f0dac2ebf968bc4c07c16669ef46fbfaaea"
	for _, dir := range templateSources {
		d := pairData(t, "K7QM-4ZTD")
		d.Image = ref
		out := render(t, dir, d)
		for name, text := range map[string]string{"docker": out.Docker, "compose": out.Compose, "kubernetes": out.Kubernetes} {
			if !strings.Contains(text, ref) {
				t.Errorf("[%s] %s snippet does not run %s:\n%s", dir, name, ref, text)
			}
		}
		if !strings.Contains(out.CLI, "V='v0.4.2'") {
			t.Errorf("[%s] the CLI snippet lost the tag when the image is pinned by digest:\n%s", dir, out.CLI)
		}
	}
}
