// Package config provides configuration loading and validation for the
// AgentShield SDK. Configuration is read from JSON files and can be
// overridden with environment variables using the AGENTSHIELD_ prefix.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// Config holds the AgentShield SDK configuration.
type Config struct {
	TenantID      string        `json:"tenant_id" yaml:"tenant_id"`
	AgentID       string        `json:"agent_id" yaml:"agent_id"`
	LogLevel      string        `json:"log_level" yaml:"log_level"`
	OfflineMode   bool          `json:"offline_mode" yaml:"offline_mode"`
	FailMode      string        `json:"fail_mode" yaml:"fail_mode"`
	BundlePath    string        `json:"bundle_path" yaml:"bundle_path"`
	CacheDir      string        `json:"cache_dir" yaml:"cache_dir"`
	CloudEndpoint string        `json:"cloud_endpoint" yaml:"cloud_endpoint"`
	APIKey        string        `json:"api_key" yaml:"api_key"`
	SyncInterval  time.Duration `json:"sync_interval" yaml:"sync_interval"`
	EngineTimeout time.Duration `json:"engine_timeout" yaml:"engine_timeout"`
	ShortCircuit  bool          `json:"short_circuit_critical_deny" yaml:"short_circuit_critical_deny"`
}

// jsonConfig is an intermediate type for JSON unmarshalling that uses
// string representations for durations.
type jsonConfig struct {
	TenantID      string `json:"tenant_id"`
	AgentID       string `json:"agent_id"`
	LogLevel      string `json:"log_level"`
	OfflineMode   bool   `json:"offline_mode"`
	FailMode      string `json:"fail_mode"`
	BundlePath    string `json:"bundle_path"`
	CacheDir      string `json:"cache_dir"`
	CloudEndpoint string `json:"cloud_endpoint"`
	APIKey        string `json:"api_key"`
	SyncInterval  string `json:"sync_interval"`
	EngineTimeout string `json:"engine_timeout"`
	ShortCircuit  bool   `json:"short_circuit_critical_deny"`
}

// DefaultConfig returns a Config populated with sensible defaults.
func DefaultConfig() *Config {
	return &Config{
		LogLevel:      "info",
		OfflineMode:   false,
		FailMode:      "closed",
		CacheDir:      "/tmp/agentshield/cache",
		CloudEndpoint: "https://api.agentshield.dev",
		SyncInterval:  60 * time.Second,
		EngineTimeout: 5 * time.Second,
		ShortCircuit:  true,
	}
}

// LoadFromFile loads configuration from a JSON file at the given path,
// starting with default values. After loading the file, environment
// variable overrides (with prefix AGENTSHIELD_) are applied.
func LoadFromFile(path string) (*Config, error) {
	cfg := DefaultConfig()

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading config file: %w", err)
	}

	var jc jsonConfig
	if err := json.Unmarshal(data, &jc); err != nil {
		return nil, fmt.Errorf("parsing config file: %w", err)
	}

	// Apply JSON values onto defaults.
	if jc.TenantID != "" {
		cfg.TenantID = jc.TenantID
	}
	if jc.AgentID != "" {
		cfg.AgentID = jc.AgentID
	}
	if jc.LogLevel != "" {
		cfg.LogLevel = jc.LogLevel
	}
	if jc.FailMode != "" {
		cfg.FailMode = jc.FailMode
	}
	if jc.BundlePath != "" {
		cfg.BundlePath = jc.BundlePath
	}
	if jc.CacheDir != "" {
		cfg.CacheDir = jc.CacheDir
	}
	if jc.CloudEndpoint != "" {
		cfg.CloudEndpoint = jc.CloudEndpoint
	}
	if jc.APIKey != "" {
		cfg.APIKey = jc.APIKey
	}
	if jc.SyncInterval != "" {
		d, err := time.ParseDuration(jc.SyncInterval)
		if err != nil {
			return nil, fmt.Errorf("parsing sync_interval: %w", err)
		}
		cfg.SyncInterval = d
	}
	if jc.EngineTimeout != "" {
		d, err := time.ParseDuration(jc.EngineTimeout)
		if err != nil {
			return nil, fmt.Errorf("parsing engine_timeout: %w", err)
		}
		cfg.EngineTimeout = d
	}
	// Booleans need special handling since false is zero value.
	cfg.OfflineMode = jc.OfflineMode
	cfg.ShortCircuit = jc.ShortCircuit

	// Apply environment variable overrides.
	applyEnvOverrides(cfg)

	return cfg, nil
}

// applyEnvOverrides reads AGENTSHIELD_* environment variables and applies
// them to the config, overriding file-loaded values.
func applyEnvOverrides(cfg *Config) {
	if v := os.Getenv("AGENTSHIELD_TENANT_ID"); v != "" {
		cfg.TenantID = v
	}
	if v := os.Getenv("AGENTSHIELD_AGENT_ID"); v != "" {
		cfg.AgentID = v
	}
	if v := os.Getenv("AGENTSHIELD_LOG_LEVEL"); v != "" {
		cfg.LogLevel = v
	}
	if v := os.Getenv("AGENTSHIELD_OFFLINE_MODE"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.OfflineMode = b
		}
	}
	if v := os.Getenv("AGENTSHIELD_FAIL_MODE"); v != "" {
		cfg.FailMode = v
	}
	if v := os.Getenv("AGENTSHIELD_BUNDLE_PATH"); v != "" {
		cfg.BundlePath = v
	}
	if v := os.Getenv("AGENTSHIELD_CACHE_DIR"); v != "" {
		cfg.CacheDir = v
	}
	if v := os.Getenv("AGENTSHIELD_CLOUD_ENDPOINT"); v != "" {
		cfg.CloudEndpoint = v
	}
	if v := os.Getenv("AGENTSHIELD_API_KEY"); v != "" {
		cfg.APIKey = v
	}
	if v := os.Getenv("AGENTSHIELD_SYNC_INTERVAL"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.SyncInterval = d
		}
	}
	if v := os.Getenv("AGENTSHIELD_ENGINE_TIMEOUT"); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			cfg.EngineTimeout = d
		}
	}
	if v := os.Getenv("AGENTSHIELD_SHORT_CIRCUIT"); v != "" {
		if b, err := strconv.ParseBool(v); err == nil {
			cfg.ShortCircuit = b
		}
	}
}

// Validate checks that the configuration is valid and returns an error
// describing any problems found.
func (c *Config) Validate() error {
	var errs []string

	if c.TenantID == "" {
		errs = append(errs, "tenant_id is required")
	}
	if c.AgentID == "" {
		errs = append(errs, "agent_id is required")
	}

	validLogLevels := map[string]bool{
		"debug": true, "info": true, "warn": true, "error": true,
	}
	if !validLogLevels[strings.ToLower(c.LogLevel)] {
		errs = append(errs, fmt.Sprintf("invalid log_level %q: must be debug, info, warn, or error", c.LogLevel))
	}

	if c.FailMode != "open" && c.FailMode != "closed" {
		errs = append(errs, fmt.Sprintf("invalid fail_mode %q: must be \"open\" or \"closed\"", c.FailMode))
	}

	if c.SyncInterval <= 0 {
		errs = append(errs, "sync_interval must be positive")
	}
	if c.EngineTimeout <= 0 {
		errs = append(errs, "engine_timeout must be positive")
	}

	if !c.OfflineMode && c.APIKey == "" {
		errs = append(errs, "api_key is required when offline_mode is false")
	}

	if len(errs) > 0 {
		return errors.New("config validation failed: " + strings.Join(errs, "; "))
	}
	return nil
}
