package config

// The models used when none is named. A provider shuts a model down after a
// year or two, and every call then fails: check them with each release.
const (
	DefaultClaudeModel = "claude-sonnet-5-6"
	DefaultOpenAIModel = "gpt-6-luna"
	DefaultGeminiModel = "gemini-3.8-flash"
)

// defaultPlatformModel is the model of a platform provider when
// AI_PLATFORM_MODEL is not set.
func defaultPlatformModel(provider string) string {
	switch provider {
	case "openai":
		return DefaultOpenAIModel
	case "gemini":
		return DefaultGeminiModel
	}
	return DefaultClaudeModel
}
