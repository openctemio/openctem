package config

import "testing"

// The default model is one of the chosen provider, and a named one is kept.
func TestPlatformModel(t *testing.T) {
	for provider, want := range map[string]string{"": DefaultClaudeModel, "claude": DefaultClaudeModel, "openai": DefaultOpenAIModel, "gemini": DefaultGeminiModel} {
		t.Setenv("AI_PLATFORM_PROVIDER", provider)
		t.Setenv("AI_PLATFORM_MODEL", "")
		cfg, err := Load()
		if err != nil {
			t.Fatal(err)
		}
		if got := cfg.AITriage.PlatformModel; got != want {
			t.Errorf("%q: %s, want %s", provider, got, want)
		}
		t.Setenv("AI_PLATFORM_MODEL", "mine")
		if cfg, err = Load(); err != nil || cfg.AITriage.PlatformModel != "mine" {
			t.Errorf("%q: the named model is not kept: %v", provider, err)
		}
	}
}
