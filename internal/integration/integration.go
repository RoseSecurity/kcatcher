// Copyright (c) RoseSecurity
// SPDX-License-Identifier: Apache-2.0

// Package integration provides integration between all enterprise components,
// ensuring proper initialization and coordination of logging, audit, metrics,
// storage, compliance, and other systems for regulatory compliance.
package integration

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/RoseSecurity/kcatcher/internal/audit"
	"github.com/RoseSecurity/kcatcher/internal/compliance"
	"github.com/RoseSecurity/kcatcher/internal/config"
	"github.com/RoseSecurity/kcatcher/internal/logging"
	"github.com/RoseSecurity/kcatcher/internal/metrics"
	"github.com/RoseSecurity/kcatcher/internal/storage"
)

// Manager manages all enterprise components.
type Manager struct {
	config   *config.Config
	logger   logging.Logger
	auditRec audit.Recorder
	store    storage.Store
}

// NewManager creates a new integration manager.
func NewManager(cfg *config.Config) (*Manager, error) {
	m := &Manager{config: cfg}

	// Initialize logging
	if err := m.initLogging(); err != nil {
		return nil, fmt.Errorf("failed to initialize logging: %w", err)
	}

	// Initialize audit
	if err := m.initAudit(); err != nil {
		return nil, fmt.Errorf("failed to initialize audit: %w", err)
	}

	// Initialize storage
	if err := m.initStorage(); err != nil {
		return nil, fmt.Errorf("failed to initialize storage: %w", err)
	}

	// Initialize metrics
	metrics.InitGlobalCollector(metrics.NewCollector())

	return m, nil
}

// initLogging initializes the logging system.
func (m *Manager) initLogging() error {
	var backends []logging.Backend

	level := logging.LevelInfo
	switch m.config.Logging.Level {
	case "DEBUG":
		level = logging.LevelDebug
	case "INFO":
		level = logging.LevelInfo
	case "WARN":
		level = logging.LevelWarn
	case "ERROR":
		level = logging.LevelError
	case "FATAL":
		level = logging.LevelFatal
	}

	for _, backendName := range m.config.Logging.Backends {
		switch backendName {
		case "stdout":
			backends = append(backends, logging.NewWriterBackend(os.Stdout))
		case "stderr":
			backends = append(backends, logging.NewWriterBackend(os.Stderr))
		case "file":
			if m.config.Logging.File != "" {
				fileBackend, err := logging.NewFileBackend(
					m.config.Logging.File,
					m.config.Logging.MaxSize,
					m.config.Logging.MaxFiles,
				)
				if err != nil {
					return err
				}
				backends = append(backends, fileBackend)
			}
		}
	}

	if len(backends) == 0 {
		backends = append(backends, logging.NewWriterBackend(os.Stdout))
	}

	logger := logging.NewLogger(level, backends...)
	logging.InitGlobalLogger(level, backends...)
	m.logger = logger

	return nil
}

// initAudit initializes the audit system.
func (m *Manager) initAudit() error {
	if !m.config.Audit.Enabled {
		return nil
	}

	// Ensure directory exists
	dbPath := m.config.Audit.Database
	if err := os.MkdirAll(filepath.Dir(dbPath), 0755); err != nil {
		return fmt.Errorf("failed to create audit directory: %w", err)
	}

	recorder, err := audit.NewSQLiteRecorder(dbPath)
	if err != nil {
		return err
	}

	audit.InitDefaultRecorder(recorder)
	m.auditRec = recorder

	return nil
}

// initStorage initializes the storage system.
func (m *Manager) initStorage() error {
	// Ensure directory exists
	dbPath := m.config.Storage.Database
	if err := os.MkdirAll(filepath.Dir(dbPath), 0755); err != nil {
		return fmt.Errorf("failed to create storage directory: %w", err)
	}

	store, err := storage.NewSQLiteStore(dbPath)
	if err != nil {
		return err
	}

	m.store = store
	return nil
}

// GetLogger returns the logger.
func (m *Manager) GetLogger() logging.Logger {
	return m.logger
}

// GetAuditRecorder returns the audit recorder.
func (m *Manager) GetAuditRecorder() audit.Recorder {
	return m.auditRec
}

// GetStore returns the storage store.
func (m *Manager) GetStore() storage.Store {
	return m.store
}

// RecordAnalysis records an analysis operation in audit and storage.
func (m *Manager) RecordAnalysis(ctx context.Context, report *storage.Report) error {
	// Record in audit
	if m.auditRec != nil {
		event := audit.NewEvent(audit.EventTypeAnalysisCompleted).
			WithUserID(report.UserID).
			WithCorrelationID(report.CorrelationID).
			WithOperation("security_analysis").
			WithResource("cluster", fmt.Sprintf("%v", report.Brokers)).
			WithSuccess(true).
			WithMetadata(map[string]interface{}{
				"report_id": report.ID,
				"cluster_name": report.ClusterName,
			})
		if err := audit.Record(ctx, event); err != nil {
			return fmt.Errorf("failed to record audit event: %w", err)
		}
	}

	// Store report
	if m.store != nil {
		if err := m.store.SaveReport(ctx, report); err != nil {
			return fmt.Errorf("failed to save report: %w", err)
		}
	}

	return nil
}

// GenerateComplianceReports generates compliance reports.
func (m *Manager) GenerateComplianceReports(ctx context.Context, analysisResult interface{}, metadata interface{}) ([]*compliance.ComplianceReport, error) {
	// This would need proper type conversion in a real implementation
	// For now, we'll return empty reports
	return []*compliance.ComplianceReport{}, nil
}

// Close closes all resources.
func (m *Manager) Close() error {
	var lastErr error
	if m.auditRec != nil {
		if err := m.auditRec.Close(); err != nil {
			lastErr = err
		}
	}
	if m.store != nil {
		if err := m.store.Close(); err != nil {
			lastErr = err
		}
	}
	return lastErr
}

