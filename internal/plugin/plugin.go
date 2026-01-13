// Copyright (c) RoseSecurity
// SPDX-License-Identifier: Apache-2.0

// Package plugin provides a plugin architecture for extending kcatcher
// with custom security rules and analysis capabilities.
package plugin

import (
	"context"
	"fmt"
	"plugin"
	"sync"
)

// RulePlugin is the interface that plugins must implement.
type RulePlugin interface {
	// Name returns the plugin name.
	Name() string
	// Version returns the plugin version.
	Version() string
	// GetRules returns the security rules provided by this plugin.
	GetRules() []Rule
	// Initialize initializes the plugin with configuration.
	Initialize(config map[string]interface{}) error
	// Shutdown shuts down the plugin.
	Shutdown() error
}

// Rule represents a plugin-provided security rule.
type Rule interface {
	// ID returns the rule ID.
	ID() string
	// Name returns the rule name.
	Name() string
	// Description returns the rule description.
	Description() string
	// Evaluate evaluates the rule and returns findings.
	Evaluate(ctx context.Context, data interface{}) ([]Finding, error)
}

// Finding represents a finding from a plugin rule.
type Finding struct {
	RuleID      string            `json:"rule_id"`
	Title       string            `json:"title"`
	Description string            `json:"description"`
	Severity    string            `json:"severity"`
	Category    string            `json:"category"`
	Resource    string            `json:"resource,omitempty"`
	Remediation string            `json:"remediation,omitempty"`
	Metadata    map[string]interface{} `json:"metadata,omitempty"`
}

// Manager manages plugins.
type Manager struct {
	plugins map[string]*LoadedPlugin
	mu      sync.RWMutex
}

// LoadedPlugin represents a loaded plugin.
type LoadedPlugin struct {
	Path   string
	Plugin RulePlugin
	Config map[string]interface{}
}

// NewManager creates a new plugin manager.
func NewManager() *Manager {
	return &Manager{
		plugins: make(map[string]*LoadedPlugin),
	}
}

// LoadPlugin loads a plugin from a file.
func (m *Manager) LoadPlugin(path string, config map[string]interface{}) error {
	p, err := plugin.Open(path)
	if err != nil {
		return fmt.Errorf("failed to open plugin: %w", err)
	}

	symbol, err := p.Lookup("Plugin")
	if err != nil {
		return fmt.Errorf("plugin does not export Plugin symbol: %w", err)
	}

	rulePlugin, ok := symbol.(RulePlugin)
	if !ok {
		return fmt.Errorf("plugin does not implement RulePlugin interface")
	}

	if err := rulePlugin.Initialize(config); err != nil {
		return fmt.Errorf("failed to initialize plugin: %w", err)
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.plugins[rulePlugin.Name()] = &LoadedPlugin{
		Path:   path,
		Plugin: rulePlugin,
		Config: config,
	}

	return nil
}

// UnloadPlugin unloads a plugin.
func (m *Manager) UnloadPlugin(name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	loaded, ok := m.plugins[name]
	if !ok {
		return fmt.Errorf("plugin not found: %s", name)
	}

	if err := loaded.Plugin.Shutdown(); err != nil {
		return fmt.Errorf("failed to shutdown plugin: %w", err)
	}

	delete(m.plugins, name)
	return nil
}

// GetPlugin returns a loaded plugin.
func (m *Manager) GetPlugin(name string) (RulePlugin, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	loaded, ok := m.plugins[name]
	if !ok {
		return nil, fmt.Errorf("plugin not found: %s", name)
	}

	return loaded.Plugin, nil
}

// ListPlugins returns all loaded plugins.
func (m *Manager) ListPlugins() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()

	names := make([]string, 0, len(m.plugins))
	for name := range m.plugins {
		names = append(names, name)
	}
	return names
}

// GetAllRules returns all rules from all plugins.
func (m *Manager) GetAllRules() []Rule {
	m.mu.RLock()
	defer m.mu.RUnlock()

	var allRules []Rule
	for _, loaded := range m.plugins {
		rules := loaded.Plugin.GetRules()
		allRules = append(allRules, rules...)
	}
	return allRules
}

// Shutdown shuts down all plugins.
func (m *Manager) Shutdown() error {
	m.mu.Lock()
	defer m.mu.Unlock()

	var lastErr error
	for name, loaded := range m.plugins {
		if err := loaded.Plugin.Shutdown(); err != nil {
			lastErr = err
		}
		delete(m.plugins, name)
	}
	return lastErr
}

