// Copyright (c) RoseSecurity
// SPDX-License-Identifier: Apache-2.0

// Package storage provides report persistence and archival capabilities
// for maintaining historical security assessment data.
package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/RoseSecurity/kcatcher/internal/output"
	_ "github.com/mattn/go-sqlite3"
)

// Store provides report storage functionality.
type Store interface {
	SaveReport(ctx context.Context, report *Report) error
	GetReport(ctx context.Context, id string) (*Report, error)
	QueryReports(ctx context.Context, query *ReportQuery) ([]*Report, error)
	DeleteReport(ctx context.Context, id string) error
	Close() error
}

// Report represents a stored security analysis report.
type Report struct {
	ID            string                 `json:"id"`
	Timestamp     time.Time              `json:"timestamp"`
	ClusterName   string                 `json:"cluster_name,omitempty"`
	Brokers       []string               `json:"brokers"`
	UserID        string                 `json:"user_id,omitempty"`
	CorrelationID string                 `json:"correlation_id,omitempty"`
	Data          *output.OutputData      `json:"data"`
	Metadata      map[string]interface{} `json:"metadata,omitempty"`
}

// ReportQuery represents a query for reports.
type ReportQuery struct {
	ClusterName   string     `json:"cluster_name,omitempty"`
	UserID        string     `json:"user_id,omitempty"`
	StartTime     *time.Time `json:"start_time,omitempty"`
	EndTime       *time.Time `json:"end_time,omitempty"`
	Limit         int        `json:"limit,omitempty"`
	Offset        int        `json:"offset,omitempty"`
	HasAnalysis   *bool      `json:"has_analysis,omitempty"`
	MinScore      *float64   `json:"min_score,omitempty"`
	MaxScore      *float64   `json:"max_score,omitempty"`
}

// SQLiteStore stores reports in SQLite.
type SQLiteStore struct {
	db *sql.DB
}

// NewSQLiteStore creates a new SQLite report store.
func NewSQLiteStore(dbPath string) (*SQLiteStore, error) {
	db, err := sql.Open("sqlite3", dbPath+"?_journal_mode=WAL&_foreign_keys=1")
	if err != nil {
		return nil, fmt.Errorf("failed to open storage database: %w", err)
	}

	store := &SQLiteStore{db: db}
	if err := store.initSchema(); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to initialize storage schema: %w", err)
	}

	return store, nil
}

// initSchema initializes the database schema.
func (s *SQLiteStore) initSchema() error {
	schema := `
	CREATE TABLE IF NOT EXISTS reports (
		id TEXT PRIMARY KEY,
		timestamp DATETIME NOT NULL,
		cluster_name TEXT,
		brokers TEXT NOT NULL,
		user_id TEXT,
		correlation_id TEXT,
		data TEXT NOT NULL,
		metadata TEXT,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE INDEX IF NOT EXISTS idx_reports_timestamp ON reports(timestamp);
	CREATE INDEX IF NOT EXISTS idx_reports_cluster_name ON reports(cluster_name);
	CREATE INDEX IF NOT EXISTS idx_reports_user_id ON reports(user_id);
	CREATE INDEX IF NOT EXISTS idx_reports_correlation_id ON reports(correlation_id);
	`

	_, err := s.db.Exec(schema)
	return err
}

// SaveReport saves a report.
func (s *SQLiteStore) SaveReport(ctx context.Context, report *Report) error {
	brokersJSON, _ := json.Marshal(report.Brokers)
	dataJSON, _ := json.Marshal(report.Data)
	metadataJSON, _ := json.Marshal(report.Metadata)

	query := `
		INSERT OR REPLACE INTO reports (
			id, timestamp, cluster_name, brokers, user_id, correlation_id,
			data, metadata
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`

	_, err := s.db.ExecContext(ctx, query,
		report.ID,
		report.Timestamp,
		report.ClusterName,
		string(brokersJSON),
		report.UserID,
		report.CorrelationID,
		string(dataJSON),
		string(metadataJSON),
	)

	return err
}

// GetReport retrieves a report by ID.
func (s *SQLiteStore) GetReport(ctx context.Context, id string) (*Report, error) {
	query := `
		SELECT id, timestamp, cluster_name, brokers, user_id, correlation_id,
		       data, metadata
		FROM reports
		WHERE id = ?
	`

	var report Report
	var brokersJSON, dataJSON, metadataJSON string
	var timestamp time.Time

	err := s.db.QueryRowContext(ctx, query, id).Scan(
		&report.ID,
		&timestamp,
		&report.ClusterName,
		&brokersJSON,
		&report.UserID,
		&report.CorrelationID,
		&dataJSON,
		&metadataJSON,
	)
	if err != nil {
		if err == sql.ErrNoRows {
			return nil, fmt.Errorf("report not found: %s", id)
		}
		return nil, err
	}

	report.Timestamp = timestamp
	json.Unmarshal([]byte(brokersJSON), &report.Brokers)
	json.Unmarshal([]byte(dataJSON), &report.Data)
	json.Unmarshal([]byte(metadataJSON), &report.Metadata)

	return &report, nil
}

// QueryReports queries reports.
func (s *SQLiteStore) QueryReports(ctx context.Context, query *ReportQuery) ([]*Report, error) {
	sqlQuery := `
		SELECT id, timestamp, cluster_name, brokers, user_id, correlation_id,
		       data, metadata
		FROM reports
		WHERE 1=1
	`
	args := []interface{}{}

	if query.ClusterName != "" {
		sqlQuery += " AND cluster_name = ?"
		args = append(args, query.ClusterName)
	}

	if query.UserID != "" {
		sqlQuery += " AND user_id = ?"
		args = append(args, query.UserID)
	}

	if query.StartTime != nil {
		sqlQuery += " AND timestamp >= ?"
		args = append(args, *query.StartTime)
	}

	if query.EndTime != nil {
		sqlQuery += " AND timestamp <= ?"
		args = append(args, *query.EndTime)
	}

	sqlQuery += " ORDER BY timestamp DESC"

	if query.Limit > 0 {
		sqlQuery += fmt.Sprintf(" LIMIT %d", query.Limit)
		if query.Offset > 0 {
			sqlQuery += fmt.Sprintf(" OFFSET %d", query.Offset)
		}
	}

	rows, err := s.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var reports []*Report
	for rows.Next() {
		var report Report
		var brokersJSON, dataJSON, metadataJSON string
		var timestamp time.Time

		err := rows.Scan(
			&report.ID,
			&timestamp,
			&report.ClusterName,
			&brokersJSON,
			&report.UserID,
			&report.CorrelationID,
			&dataJSON,
			&metadataJSON,
		)
		if err != nil {
			return nil, err
		}

		report.Timestamp = timestamp
		json.Unmarshal([]byte(brokersJSON), &report.Brokers)
		json.Unmarshal([]byte(dataJSON), &report.Data)
		json.Unmarshal([]byte(metadataJSON), &report.Metadata)

		// Apply post-query filters
		if query.HasAnalysis != nil {
			hasAnalysis := report.Data.Analysis != nil
			if *query.HasAnalysis != hasAnalysis {
				continue
			}
		}

		if query.MinScore != nil || query.MaxScore != nil {
			score := 0.0
			if report.Data.Analysis != nil && report.Data.Analysis.Summary != nil {
				score = report.Data.Analysis.Summary.SecurityScore
			}
			if query.MinScore != nil && score < *query.MinScore {
				continue
			}
			if query.MaxScore != nil && score > *query.MaxScore {
				continue
			}
		}

		reports = append(reports, &report)
	}

	return reports, rows.Err()
}

// DeleteReport deletes a report.
func (s *SQLiteStore) DeleteReport(ctx context.Context, id string) error {
	query := "DELETE FROM reports WHERE id = ?"
	_, err := s.db.ExecContext(ctx, query, id)
	return err
}

// Close closes the store.
func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

