package unit

import (
	"testing"
	"time"

	userdom "github.com/openctemio/openctem/server/pkg/domain/user"
)

var timeZero = time.Time{}

// The subjects of the golden table that hold one renamed permission, by the
// name of its constant.
var oneRightSubjects = map[string]string{
	"AITriageTrigger": "ai_triage:trigger", "AIWorkTake": "ai_work:take", "AITriageRead": "ai_triage:read",
	"AIKnowledgeRead": "ai_knowledge:read", "AIKnowledgeManage": "ai_knowledge:manage",
	"AISettingsRead": "ai_settings:read", "AISettingsLimit": "ai_settings:limit",
	"AIAccessManage": "ai_access:manage", "AIConnectionsManage": "ai_connections:manage",
}

func localUserForTest(t *testing.T) *userdom.User {
	t.Helper()
	u, err := userdom.NewLocalUser("renamed@example.com", "Renamed", "x")
	if err != nil {
		t.Fatal(err)
	}
	return u
}
