package llm

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/openctemio/openctem/server/internal/config"
	"github.com/openctemio/openctem/server/pkg/crypto"
	"github.com/openctemio/openctem/server/pkg/domain/tenant"
)

// devFactory is a factory as in development without an encryption key.
func devFactory(cfg config.AITriageConfig) *Factory {
	return NewFactoryWithEncryption(cfg, crypto.NewNoOpEncryptor())
}

// Without an encryptor an organization's own key is refused, not used as if
// it had been stored in clear.
func TestFactory_NoEncryptorRefusesOrganizationKeys(t *testing.T) {
	for name, f := range map[string]*Factory{"plain": NewFactory(config.AITriageConfig{}), "nil encryptor": NewFactoryWithEncryption(config.AITriageConfig{}, nil)} {
		if _, err := f.CreateProvider(tenant.AISettings{Mode: tenant.AIModeBYOK, Provider: tenant.LLMProviderClaude, APIKey: "stored-in-clear"}); err == nil {
			t.Errorf("%s: a key was accepted without an encryptor", name)
		}
	}
}

func TestFactory_CreateProvider(t *testing.T) {
	tests := []struct {
		name           string
		platformConfig config.AITriageConfig
		aiSettings     tenant.AISettings
		wantProvider   string
		wantErr        bool
		errContains    string
	}{
		{
			name: "platform mode with claude",
			platformConfig: config.AITriageConfig{
				PlatformProvider: "claude",
				AnthropicAPIKey:  "test-key",
			},
			aiSettings: tenant.AISettings{
				Mode: tenant.AIModePlatform,
			},
			wantProvider: "claude",
			wantErr:      false,
		},
		{
			name: "platform mode with openai",
			platformConfig: config.AITriageConfig{
				PlatformProvider: "openai",
				OpenAIAPIKey:     "test-key",
			},
			aiSettings: tenant.AISettings{
				Mode: tenant.AIModePlatform,
			},
			wantProvider: "openai",
			wantErr:      false,
		},
		{
			name:           "byok mode with claude",
			platformConfig: config.AITriageConfig{},
			aiSettings: tenant.AISettings{
				Mode:     tenant.AIModeBYOK,
				Provider: tenant.LLMProviderClaude,
				APIKey:   "tenant-key",
			},
			wantProvider: "claude",
			wantErr:      false,
		},
		{
			name:           "byok mode with openai",
			platformConfig: config.AITriageConfig{},
			aiSettings: tenant.AISettings{
				Mode:     tenant.AIModeBYOK,
				Provider: tenant.LLMProviderOpenAI,
				APIKey:   "tenant-key",
			},
			wantProvider: "openai",
			wantErr:      false,
		},
		{
			name:           "disabled mode",
			platformConfig: config.AITriageConfig{},
			aiSettings: tenant.AISettings{
				Mode: tenant.AIModeDisabled,
			},
			wantErr:     true,
			errContains: "disabled",
		},
		{
			name:           "platform without a key",
			platformConfig: config.AITriageConfig{},
			aiSettings: tenant.AISettings{
				Mode: tenant.AIModePlatform,
			},
			wantErr:     true,
			errContains: "not configured",
		},
		{
			name:           "byok without API key",
			platformConfig: config.AITriageConfig{},
			aiSettings: tenant.AISettings{
				Mode:     tenant.AIModeBYOK,
				Provider: tenant.LLMProviderClaude,
				APIKey:   "",
			},
			wantErr:     true,
			errContains: "not configured",
		},
		{
			name: "empty mode defaults to platform",
			platformConfig: config.AITriageConfig{
				PlatformProvider: "claude",
				AnthropicAPIKey:  "test-key",
			},
			aiSettings: tenant.AISettings{
				Mode: "", // empty
			},
			wantProvider: "claude",
			wantErr:      false,
		},
		{
			name: "platform claude without API key",
			platformConfig: config.AITriageConfig{
				PlatformProvider: "claude",
				AnthropicAPIKey:  "", // missing
			},
			aiSettings: tenant.AISettings{
				Mode: tenant.AIModePlatform,
			},
			wantErr:     true,
			errContains: "ANTHROPIC_API_KEY",
		},
		{
			name: "platform openai without API key",
			platformConfig: config.AITriageConfig{
				PlatformProvider: "openai",
				OpenAIAPIKey:     "", // missing
			},
			aiSettings: tenant.AISettings{
				Mode: tenant.AIModePlatform,
			},
			wantErr:     true,
			errContains: "OPENAI_API_KEY",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			factory := devFactory(tt.platformConfig)

			provider, err := factory.CreateProvider(tt.aiSettings)

			if tt.wantErr {
				assert.Error(t, err)
				if tt.errContains != "" {
					assert.Contains(t, err.Error(), tt.errContains)
				}
				return
			}

			assert.NoError(t, err)
			assert.NotNil(t, provider)
			assert.Equal(t, tt.wantProvider, provider.Name())
		})
	}
}

func TestFactory_IsPlatformEnabled(t *testing.T) {
	tests := []struct {
		name           string
		platformConfig config.AITriageConfig
		want           bool
	}{
		{
			name: "enabled with claude key",
			platformConfig: config.AITriageConfig{
				PlatformProvider: "claude",
				AnthropicAPIKey:  "test-key",
			},
			want: true,
		},
		{
			name: "enabled with openai key",
			platformConfig: config.AITriageConfig{
				PlatformProvider: "openai",
				OpenAIAPIKey:     "test-key",
			},
			want: true,
		},
		{
			name: "a key is enough",
			platformConfig: config.AITriageConfig{
				AnthropicAPIKey: "test-key",
			},
			want: true,
		},
		{
			name:           "enabled but no keys",
			platformConfig: config.AITriageConfig{},
			want:           false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			factory := devFactory(tt.platformConfig)
			assert.Equal(t, tt.want, factory.IsPlatformEnabled())
		})
	}
}

func TestFactory_CreateProvider_WithModelOverride(t *testing.T) {
	factory := devFactory(config.AITriageConfig{})

	t.Run("BYOK claude with model override", func(t *testing.T) {
		provider, err := factory.CreateProvider(tenant.AISettings{
			Mode:          tenant.AIModeBYOK,
			Provider:      tenant.LLMProviderClaude,
			APIKey:        "test-key",
			ModelOverride: "claude-3-haiku-20240307",
		})

		assert.NoError(t, err)
		assert.Equal(t, "claude-3-haiku-20240307", provider.Model())
	})

	t.Run("BYOK openai with model override", func(t *testing.T) {
		provider, err := factory.CreateProvider(tenant.AISettings{
			Mode:          tenant.AIModeBYOK,
			Provider:      tenant.LLMProviderOpenAI,
			APIKey:        "test-key",
			ModelOverride: "gpt-4-turbo",
		})

		assert.NoError(t, err)
		assert.Equal(t, "gpt-4-turbo", provider.Model())
	})

	t.Run("BYOK claude without model override uses default", func(t *testing.T) {
		provider, err := factory.CreateProvider(tenant.AISettings{
			Mode:     tenant.AIModeBYOK,
			Provider: tenant.LLMProviderClaude,
			APIKey:   "test-key",
		})

		assert.NoError(t, err)
		assert.Equal(t, defaultClaudeModel, provider.Model())
	})

	t.Run("BYOK openai without model override uses default", func(t *testing.T) {
		provider, err := factory.CreateProvider(tenant.AISettings{
			Mode:     tenant.AIModeBYOK,
			Provider: tenant.LLMProviderOpenAI,
			APIKey:   "test-key",
		})

		assert.NoError(t, err)
		assert.Equal(t, defaultOpenAIModel, provider.Model())
	})

	t.Run("BYOK openai_compatible without a key", func(t *testing.T) {
		provider, err := factory.CreateProvider(tenant.AISettings{
			Mode:          tenant.AIModeBYOK,
			Provider:      tenant.LLMProviderOpenAICompatible,
			BaseURL:       "https://1.1.1.1/v1",
			ModelOverride: "llama-3",
		})

		assert.NoError(t, err)
		assert.Equal(t, "llama-3", provider.Model())
	})

	t.Run("BYOK openai_compatible without a key keeps the public-only rule", func(t *testing.T) {
		_, err := factory.CreateProvider(tenant.AISettings{
			Mode:          tenant.AIModeBYOK,
			Provider:      tenant.LLMProviderOpenAICompatible,
			BaseURL:       "https://169.254.169.254/v1",
			ModelOverride: "llama-3",
		})

		assert.Error(t, err)
	})

	t.Run("BYOK claude without a key is refused", func(t *testing.T) {
		_, err := factory.CreateProvider(tenant.AISettings{Mode: tenant.AIModeBYOK, Provider: tenant.LLMProviderClaude})
		assert.ErrorIs(t, err, ErrProviderNotConfigured)
	})
}
