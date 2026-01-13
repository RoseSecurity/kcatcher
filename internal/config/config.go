// Copyright (c) RoseSecurity
// SPDX-License-Identifier: Apache-2.0

// Package config provides comprehensive configuration management
// with support for files, environment variables, and secrets management.
package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config represents the application configuration.
type Config struct {
	// Logging configuration
	Logging LoggingConfig `yaml:"logging" json:"logging"`

	// Audit configuration
	Audit AuditConfig `yaml:"audit" json:"audit"`

	// Storage configuration
	Storage StorageConfig `yaml:"storage" json:"storage"`

	// API configuration
	API APIConfig `yaml:"api" json:"api"`

	// Metrics configuration
	Metrics MetricsConfig `yaml:"metrics" json:"metrics"`

	// Compliance configuration
	Compliance ComplianceConfig `yaml:"compliance" json:"compliance"`

	// Plugin configuration
	Plugins PluginsConfig `yaml:"plugins" json:"plugins"`

	// Rate limiting configuration
	RateLimit RateLimitConfig `yaml:"rate_limit" json:"rate_limit"`
}

// LoggingConfig represents logging configuration.
type LoggingConfig struct {
	Level      string   `yaml:"level" json:"level"`
	Backends   []string `yaml:"backends" json:"backends"`
	File       string   `yaml:"file,omitempty" json:"file,omitempty"`
	MaxSize    int64    `yaml:"max_size,omitempty" json:"max_size,omitempty"`
	MaxFiles   int      `yaml:"max_files,omitempty" json:"max_files,omitempty"`
}

// AuditConfig represents audit configuration.
type AuditConfig struct {
	Enabled  bool   `yaml:"enabled" json:"enabled"`
	Database string `yaml:"database" json:"database"`
}

// StorageConfig represents storage configuration.
type StorageConfig struct {
	Database string `yaml:"database" json:"database"`
}

// APIConfig represents API configuration.
type APIConfig struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Address string `yaml:"address" json:"address"`
	Port    int    `yaml:"port" json:"port"`
}

// MetricsConfig represents metrics configuration.
type MetricsConfig struct {
	Enabled bool   `yaml:"enabled" json:"enabled"`
	Path    string `yaml:"path" json:"path"`
}

// ComplianceConfig represents compliance configuration.
type ComplianceConfig struct {
	Frameworks []string `yaml:"frameworks" json:"frameworks"`
}

// PluginsConfig represents plugin configuration.
type PluginsConfig struct {
	Enabled bool              `yaml:"enabled" json:"enabled"`
	Paths   []string          `yaml:"paths" json:"paths"`
	Config  map[string]interface{} `yaml:"config" json:"config"`
}

// RateLimitConfig represents rate limiting configuration.
type RateLimitConfig struct {
	Enabled     bool          `yaml:"enabled" json:"enabled"`
	RequestsPer int           `yaml:"requests_per" json:"requests_per"`
	Window      time.Duration `yaml:"window" json:"window"`
}

// Load loads configuration from a file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file: %w", err)
	}

	var config Config
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".yaml", ".yml":
		if err := yaml.Unmarshal(data, &config); err != nil {
			return nil, fmt.Errorf("failed to parse YAML config: %w", err)
		}
	case ".json":
		if err := json.Unmarshal(data, &config); err != nil {
			return nil, fmt.Errorf("failed to parse JSON config: %w", err)
		}
	default:
		return nil, fmt.Errorf("unsupported config file format: %s", ext)
	}

	// Override with environment variables
	overrideFromEnv(&config)

	return &config, nil
}

// overrideFromEnv overrides configuration with environment variables.
func overrideFromEnv(config *Config) {
	if level := os.Getenv("KCATCHER_LOG_LEVEL"); level != "" {
		config.Logging.Level = level
	}

	if enabled := os.Getenv("KCATCHER_AUDIT_ENABLED"); enabled != "" {
		config.Audit.Enabled = enabled == "true"
	}

	if db := os.Getenv("KCATCHER_AUDIT_DATABASE"); db != "" {
		config.Audit.Database = db
	}

	if db := os.Getenv("KCATCHER_STORAGE_DATABASE"); db != "" {
		config.Storage.Database = db
	}

	if enabled := os.Getenv("KCATCHER_API_ENABLED"); enabled != "" {
		config.API.Enabled = enabled == "true"
	}

	if addr := os.Getenv("KCATCHER_API_ADDRESS"); addr != "" {
		config.API.Address = addr
	}

	if port := os.Getenv("KCATCHER_API_PORT"); port != "" {
		fmt.Sscanf(port, "%d", &config.API.Port)
	}
}

// DefaultConfig returns the default configuration.
func DefaultConfig() *Config {
	return &Config{
		Logging: LoggingConfig{
			Level:    "INFO",
			Backends: []string{"stdout"},
			MaxSize:  100 * 1024 * 1024, // 100MB
			MaxFiles: 5,
		},
		Audit: AuditConfig{
			Enabled:  true,
			Database: "audit.db",
		},
		Storage: StorageConfig{
			Database: "reports.db",
		},
		API: APIConfig{
			Enabled: false,
			Address: "0.0.0.0",
			Port:    8080,
		},
		Metrics: MetricsConfig{
			Enabled: true,
			Path:    "/metrics",
		},
		Compliance: ComplianceConfig{
			Frameworks: []string{"HIPAA", "OSHA"},
		},
		Plugins: PluginsConfig{
			Enabled: false,
			Paths:   []string{},
		},
		RateLimit: RateLimitConfig{
			Enabled:     true,
			RequestsPer: 100,
			Window:      1 * time.Minute,
		},
	}
}

