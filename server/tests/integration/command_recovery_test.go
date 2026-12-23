package integration

import (
	"context"
	"database/sql"
	"fmt"
	"testing"
	"time"

	_ "github.com/lib/pq"

	"github.com/openctemio/openctem/server/internal/testdb"
	"github.com/openctemio/openctem/server/pkg/domain/shared"
)

// TestFailExhaustedCommands tests the fail_exhausted_commands function.
// This function fails commands that have exceeded maximum retry attempts.
//
// Run with: go test -v ./tests/integration -run TestFailExhaustedCommands
func TestFailExhaustedCommands(t *testing.T) {
	db := setupCommandTestDB(t)
	defer db.Close()
	defer lockGlobalSweep(context.Background(), t, db)()

	tenantID := createTestTenantForCommand(t, db)
	offlineSensorID := createTestSensor(t, db, tenantID, "offline")

	t.Run("FailCommandsAtMaxRetries", func(t *testing.T) {
		// Create a command that has reached max retries
		cmdID := createTestCommand(t, db, tenantID, offlineSensorID, "pending", 3)

		// Run fail function
		var failed int
		err := db.QueryRow("SELECT fail_exhausted_commands(3)").Scan(&failed)
		if err != nil {
			t.Fatalf("Failed to run fail_exhausted_commands: %v", err)
		}

		if failed != 1 {
			t.Errorf("Expected 1 failed command, got %d", failed)
		}

		// Verify command was failed
		var status, errorMsg string
		err = db.QueryRow("SELECT status, error_message FROM commands WHERE id = $1", cmdID.String()).
			Scan(&status, &errorMsg)
		if err != nil {
			t.Fatalf("Failed to query command: %v", err)
		}

		if status != "failed" {
			t.Errorf("Expected status 'failed', got '%s'", status)
		}
		if errorMsg == "" {
			t.Error("Expected error_message to be set")
		}

		// Cleanup
		db.Exec("DELETE FROM commands WHERE id = $1", cmdID.String())
	})

	t.Run("DontFailCommandsUnderMaxRetries", func(t *testing.T) {
		// Create a command that has not reached max retries
		cmdID := createTestCommand(t, db, tenantID, offlineSensorID, "pending", 2)

		// Run fail function with max_retries=3
		var failed int
		err := db.QueryRow("SELECT fail_exhausted_commands(3)").Scan(&failed)
		if err != nil {
			t.Fatalf("Failed to run fail_exhausted_commands: %v", err)
		}

		if failed != 0 {
			t.Errorf("Expected 0 failed commands (under max retries), got %d", failed)
		}

		// Verify command still pending
		var status string
		err = db.QueryRow("SELECT status FROM commands WHERE id = $1", cmdID.String()).Scan(&status)
		if err != nil {
			t.Fatalf("Failed to query command: %v", err)
		}

		if status != "pending" {
			t.Errorf("Expected status 'pending', got '%s'", status)
		}

		// Cleanup
		db.Exec("DELETE FROM commands WHERE id = $1", cmdID.String())
	})

	t.Run("DontFailAlreadyFailedCommands", func(t *testing.T) {
		// Create a failed command
		cmdID := createTestCommand(t, db, tenantID, offlineSensorID, "failed", 5)

		// Run fail function
		var failed int
		err := db.QueryRow("SELECT fail_exhausted_commands(3)").Scan(&failed)
		if err != nil {
			t.Fatalf("Failed to run fail_exhausted_commands: %v", err)
		}

		if failed != 0 {
			t.Errorf("Expected 0 failed commands (already failed), got %d", failed)
		}

		// Cleanup
		db.Exec("DELETE FROM commands WHERE id = $1", cmdID.String())
	})

	t.Run("DontFailCompletedCommands", func(t *testing.T) {
		// Create a completed command with high dispatch attempts
		cmdID := createTestCommand(t, db, tenantID, offlineSensorID, "completed", 5)

		// Run fail function
		var failed int
		err := db.QueryRow("SELECT fail_exhausted_commands(3)").Scan(&failed)
		if err != nil {
			t.Fatalf("Failed to run fail_exhausted_commands: %v", err)
		}

		if failed != 0 {
			t.Errorf("Expected 0 failed commands (already completed), got %d", failed)
		}

		// Verify still completed
		var status string
		err = db.QueryRow("SELECT status FROM commands WHERE id = $1", cmdID.String()).Scan(&status)
		if err != nil {
			t.Fatalf("Failed to query command: %v", err)
		}

		if status != "completed" {
			t.Errorf("Expected status 'completed', got '%s'", status)
		}

		// Cleanup
		db.Exec("DELETE FROM commands WHERE id = $1", cmdID.String())
	})

	t.Cleanup(func() {
		cleanupCommandTestData(db, tenantID)
	})
}

// =============================================================================
// Test Helpers for Commands
// =============================================================================

func setupCommandTestDB(t *testing.T) *sql.DB {
	t.Helper()

	// No default. These tests write rows and run cross-tenant sweeps; a default
	// of "openctem" pointed an unconfigured `go test ./...` at whatever database
	// that name resolves to on the machine running it - in a dev environment, the
	// real one. Skipping is the only safe unset behavior, and it matches
	// openPlatformJobDB in internal/infra/postgres.
	dbURL := testdb.URL()
	if dbURL == "" {
		t.Skip("DATABASE_URL not set; skipping command recovery tests")
	}

	db, err := sql.Open("postgres", dbURL)
	if err != nil {
		testdb.Skipf(t, "Skipping command recovery test: %v", err)
	}

	if err := db.Ping(); err != nil {
		testdb.Skipf(t, "Skipping command recovery test: database not available: %v", err)
	}

	// Verify functions exist
	var exists bool
	err = db.QueryRow(`
		SELECT EXISTS (
			SELECT 1 FROM pg_proc WHERE proname = 'fail_exhausted_commands'
		)
	`).Scan(&exists)
	if err != nil || !exists {
		t.Skip("Skipping: fail_exhausted_commands function not found (run the migrations)")
	}

	return db
}

func createTestTenantForCommand(t *testing.T, db *sql.DB) shared.ID {
	t.Helper()

	id := shared.NewID()
	slug := fmt.Sprintf("test-cmd-%d", time.Now().UnixNano())

	_, err := db.Exec(`
		INSERT INTO tenants (id, name, slug, created_at, updated_at)
		VALUES ($1, $2, $3, NOW(), NOW())
	`, id.String(), "Command Test Tenant", slug)
	if err != nil {
		t.Fatalf("Failed to create test tenant: %v", err)
	}

	return id
}

func createTestSensor(t *testing.T, db *sql.DB, tenantID shared.ID, health string) shared.ID {
	t.Helper()

	id := shared.NewID()
	apiKeyHash := fmt.Sprintf("test-hash-%s", id.String())
	apiKeyPrefix := fmt.Sprintf("test-%s", id.String()[:4])

	_, err := db.Exec(`
		INSERT INTO sensors (id, tenant_id, name, type, status, health, api_key_hash, api_key_prefix, created_at, updated_at, last_seen_at)
		VALUES ($1, $2, $3, 'worker', 'active', $4, $5, $6, NOW(), NOW(), NOW())
	`, id.String(), tenantID.String(), fmt.Sprintf("Test Sensor %s", health), health, apiKeyHash, apiKeyPrefix)
	if err != nil {
		t.Fatalf("Failed to create test sensor: %v", err)
	}

	return id
}

func createTestCommand(t *testing.T, db *sql.DB, tenantID, sensorID shared.ID, status string, dispatchAttempts int) shared.ID {
	t.Helper()

	id := shared.NewID()

	_, err := db.Exec(`
		INSERT INTO commands (id, tenant_id, sensor_id, type, status, payload, is_platform_job, dispatch_attempts, created_at)
		VALUES ($1, $2, $3, 'scan', $4, '{}', false, $5, NOW() - INTERVAL '30 minutes')
	`, id.String(), tenantID.String(), sensorID.String(), status, dispatchAttempts)
	if err != nil {
		t.Fatalf("Failed to create test command: %v", err)
	}

	return id
}

func cleanupCommandTestData(db *sql.DB, tenantID shared.ID) {
	db.Exec("DELETE FROM commands WHERE tenant_id = $1", tenantID.String())
	db.Exec("DELETE FROM sensors WHERE tenant_id = $1", tenantID.String())
	db.Exec("DELETE FROM tenants WHERE id = $1", tenantID.String())
}
