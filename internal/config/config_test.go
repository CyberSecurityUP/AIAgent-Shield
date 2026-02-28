package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	if cfg.LogLevel != "info" {
		t.Errorf("default LogLevel = %q, want \"info\"", cfg.LogLevel)
	}
	if cfg.FailMode != "closed" {
		t.Errorf("default FailMode = %q, want \"closed\"", cfg.FailMode)
	}
	if cfg.OfflineMode {
		t.Error("default OfflineMode should be false")
	}
	if cfg.SyncInterval != 60*time.Second {
		t.Errorf("default SyncInterval = %v, want 60s", cfg.SyncInterval)
	}
	if cfg.EngineTimeout != 5*time.Second {
		t.Errorf("default EngineTimeout = %v, want 5s", cfg.EngineTimeout)
	}
	if !cfg.ShortCircuit {
		t.Error("default ShortCircuit should be true")
	}
	if cfg.CloudEndpoint != "https://api.agentshield.dev" {
		t.Errorf("default CloudEndpoint = %q, want \"https://api.agentshield.dev\"", cfg.CloudEndpoint)
	}
}

func TestLoadFromFile(t *testing.T) {
	content := `{
		"tenant_id": "tenant-123",
		"agent_id": "agent-456",
		"log_level": "debug",
		"offline_mode": false,
		"fail_mode": "open",
		"bundle_path": "/opt/bundles",
		"cache_dir": "/tmp/test-cache",
		"cloud_endpoint": "https://custom.api.dev",
		"api_key": "sk-test-key",
		"sync_interval": "30s",
		"engine_timeout": "10s",
		"short_circuit_critical_deny": false
	}`

	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("writing test config: %v", err)
	}

	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("LoadFromFile() error = %v", err)
	}

	if cfg.TenantID != "tenant-123" {
		t.Errorf("TenantID = %q, want \"tenant-123\"", cfg.TenantID)
	}
	if cfg.AgentID != "agent-456" {
		t.Errorf("AgentID = %q, want \"agent-456\"", cfg.AgentID)
	}
	if cfg.LogLevel != "debug" {
		t.Errorf("LogLevel = %q, want \"debug\"", cfg.LogLevel)
	}
	if cfg.FailMode != "open" {
		t.Errorf("FailMode = %q, want \"open\"", cfg.FailMode)
	}
	if cfg.BundlePath != "/opt/bundles" {
		t.Errorf("BundlePath = %q, want \"/opt/bundles\"", cfg.BundlePath)
	}
	if cfg.CacheDir != "/tmp/test-cache" {
		t.Errorf("CacheDir = %q, want \"/tmp/test-cache\"", cfg.CacheDir)
	}
	if cfg.CloudEndpoint != "https://custom.api.dev" {
		t.Errorf("CloudEndpoint = %q, want \"https://custom.api.dev\"", cfg.CloudEndpoint)
	}
	if cfg.APIKey != "sk-test-key" {
		t.Errorf("APIKey = %q, want \"sk-test-key\"", cfg.APIKey)
	}
	if cfg.SyncInterval != 30*time.Second {
		t.Errorf("SyncInterval = %v, want 30s", cfg.SyncInterval)
	}
	if cfg.EngineTimeout != 10*time.Second {
		t.Errorf("EngineTimeout = %v, want 10s", cfg.EngineTimeout)
	}
	if cfg.ShortCircuit {
		t.Error("ShortCircuit should be false")
	}
}

func TestLoadFromFile_MissingFile(t *testing.T) {
	_, err := LoadFromFile("/nonexistent/path/config.json")
	if err == nil {
		t.Error("LoadFromFile() should return error for missing file")
	}
}

func TestLoadFromFile_InvalidJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(path, []byte("{invalid json"), 0644); err != nil {
		t.Fatalf("writing test config: %v", err)
	}

	_, err := LoadFromFile(path)
	if err == nil {
		t.Error("LoadFromFile() should return error for invalid JSON")
	}
}

func TestLoadFromFile_DefaultsForMissingFields(t *testing.T) {
	content := `{"tenant_id": "t1", "agent_id": "a1"}`

	dir := t.TempDir()
	path := filepath.Join(dir, "minimal.json")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("writing test config: %v", err)
	}

	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("LoadFromFile() error = %v", err)
	}

	// Should use defaults for missing fields.
	if cfg.LogLevel != "info" {
		t.Errorf("missing LogLevel should default to \"info\", got %q", cfg.LogLevel)
	}
	if cfg.FailMode != "closed" {
		t.Errorf("missing FailMode should default to \"closed\", got %q", cfg.FailMode)
	}
	if cfg.SyncInterval != 60*time.Second {
		t.Errorf("missing SyncInterval should default to 60s, got %v", cfg.SyncInterval)
	}
}

func TestLoadFromFile_EnvOverrides(t *testing.T) {
	content := `{"tenant_id": "from-file", "agent_id": "a1", "api_key": "file-key"}`

	dir := t.TempDir()
	path := filepath.Join(dir, "env.json")
	if err := os.WriteFile(path, []byte(content), 0644); err != nil {
		t.Fatalf("writing test config: %v", err)
	}

	t.Setenv("AGENTSHIELD_TENANT_ID", "from-env")
	t.Setenv("AGENTSHIELD_API_KEY", "env-key")
	t.Setenv("AGENTSHIELD_LOG_LEVEL", "error")

	cfg, err := LoadFromFile(path)
	if err != nil {
		t.Fatalf("LoadFromFile() error = %v", err)
	}

	if cfg.TenantID != "from-env" {
		t.Errorf("env override: TenantID = %q, want \"from-env\"", cfg.TenantID)
	}
	if cfg.APIKey != "env-key" {
		t.Errorf("env override: APIKey = %q, want \"env-key\"", cfg.APIKey)
	}
	if cfg.LogLevel != "error" {
		t.Errorf("env override: LogLevel = %q, want \"error\"", cfg.LogLevel)
	}
}

func TestValidate_Valid(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TenantID = "tenant-1"
	cfg.AgentID = "agent-1"
	cfg.APIKey = "sk-test"

	if err := cfg.Validate(); err != nil {
		t.Errorf("Validate() unexpected error: %v", err)
	}
}

func TestValidate_MissingTenantID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.AgentID = "agent-1"
	cfg.APIKey = "sk-test"

	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() should fail without tenant_id")
	}
	if !strings.Contains(err.Error(), "tenant_id") {
		t.Errorf("error should mention tenant_id: %v", err)
	}
}

func TestValidate_MissingAgentID(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TenantID = "tenant-1"
	cfg.APIKey = "sk-test"

	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() should fail without agent_id")
	}
	if !strings.Contains(err.Error(), "agent_id") {
		t.Errorf("error should mention agent_id: %v", err)
	}
}

func TestValidate_InvalidLogLevel(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TenantID = "t"
	cfg.AgentID = "a"
	cfg.APIKey = "sk"
	cfg.LogLevel = "verbose"

	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() should fail with invalid log_level")
	}
	if !strings.Contains(err.Error(), "log_level") {
		t.Errorf("error should mention log_level: %v", err)
	}
}

func TestValidate_InvalidFailMode(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TenantID = "t"
	cfg.AgentID = "a"
	cfg.APIKey = "sk"
	cfg.FailMode = "maybe"

	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() should fail with invalid fail_mode")
	}
	if !strings.Contains(err.Error(), "fail_mode") {
		t.Errorf("error should mention fail_mode: %v", err)
	}
}

func TestValidate_MissingAPIKeyOnlineMode(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TenantID = "t"
	cfg.AgentID = "a"
	cfg.OfflineMode = false
	cfg.APIKey = ""

	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() should fail without api_key in online mode")
	}
	if !strings.Contains(err.Error(), "api_key") {
		t.Errorf("error should mention api_key: %v", err)
	}
}

func TestValidate_OfflineModeNoAPIKey(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TenantID = "t"
	cfg.AgentID = "a"
	cfg.OfflineMode = true
	cfg.APIKey = ""

	if err := cfg.Validate(); err != nil {
		t.Errorf("offline mode should not require api_key: %v", err)
	}
}

func TestValidate_InvalidDurations(t *testing.T) {
	cfg := DefaultConfig()
	cfg.TenantID = "t"
	cfg.AgentID = "a"
	cfg.APIKey = "sk"
	cfg.SyncInterval = 0

	err := cfg.Validate()
	if err == nil {
		t.Fatal("Validate() should fail with zero sync_interval")
	}
	if !strings.Contains(err.Error(), "sync_interval") {
		t.Errorf("error should mention sync_interval: %v", err)
	}
}
