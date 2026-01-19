// Copyright (c) RoseSecurity
// SPDX-License-Identifier: Apache-2.0

package audit

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	_ "github.com/mattn/go-sqlite3"
)

// SQLiteRecorder stores audit events in SQLite.
type SQLiteRecorder struct {
	db *sql.DB
}

// NewSQLiteRecorder creates a new SQLite audit recorder.
func NewSQLiteRecorder(dbPath string) (*SQLiteRecorder, error) {
	db, err := sql.Open("sqlite3", dbPath+"?_journal_mode=WAL&_foreign_keys=1")
	if err != nil {
		return nil, fmt.Errorf("failed to open audit database: %w", err)
	}

	recorder := &SQLiteRecorder{db: db}
	if err := recorder.initSchema(); err != nil {
		db.Close()
		return nil, fmt.Errorf("failed to initialize audit schema: %w", err)
	}

	return recorder, nil
}

// initSchema initializes the database schema.
func (r *SQLiteRecorder) initSchema() error {
	schema := `
	CREATE TABLE IF NOT EXISTS audit_events (
		id TEXT PRIMARY KEY,
		timestamp DATETIME NOT NULL,
		event_type TEXT NOT NULL,
		user_id TEXT,
		correlation_id TEXT,
		operation TEXT,
		resource TEXT,
		resource_type TEXT,
		success BOOLEAN NOT NULL,
		error TEXT,
		metadata TEXT,
		ip_address TEXT,
		user_agent TEXT,
		hash TEXT NOT NULL,
		created_at DATETIME DEFAULT CURRENT_TIMESTAMP
	);

	CREATE INDEX IF NOT EXISTS idx_audit_timestamp ON audit_events(timestamp);
	CREATE INDEX IF NOT EXISTS idx_audit_event_type ON audit_events(event_type);
	CREATE INDEX IF NOT EXISTS idx_audit_user_id ON audit_events(user_id);
	CREATE INDEX IF NOT EXISTS idx_audit_correlation_id ON audit_events(correlation_id);
	CREATE INDEX IF NOT EXISTS idx_audit_resource ON audit_events(resource);
	`

	_, err := r.db.Exec(schema)
	return err
}

// Record records an audit event.
func (r *SQLiteRecorder) Record(ctx context.Context, event *Event) error {
	metadataJSON, _ := json.Marshal(event.Metadata)

	query := `
		INSERT INTO audit_events (
			id, timestamp, event_type, user_id, correlation_id, operation,
			resource, resource_type, success, error, metadata, ip_address,
			user_agent, hash
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`

	_, err := r.db.ExecContext(ctx, query,
		event.ID,
		event.Timestamp,
		event.EventType,
		event.UserID,
		event.CorrelationID,
		event.Operation,
		event.Resource,
		event.ResourceType,
		event.Success,
		event.Error,
		string(metadataJSON),
		event.IPAddress,
		event.UserAgent,
		event.Hash,
	)

	return err
}

// Query queries audit events.
func (r *SQLiteRecorder) Query(ctx context.Context, query *Query) ([]*Event, error) {
	sqlQuery := "SELECT id, timestamp, event_type, user_id, correlation_id, operation, resource, resource_type, success, error, metadata, ip_address, user_agent, hash FROM audit_events WHERE 1=1"
	args := []interface{}{}

	if len(query.EventTypes) > 0 {
		placeholders := ""
		for i, et := range query.EventTypes {
			if i > 0 {
				placeholders += ","
			}
			placeholders += "?"
			args = append(args, string(et))
		}
		sqlQuery += fmt.Sprintf(" AND event_type IN (%s)", placeholders)
	}

	if query.UserID != "" {
		sqlQuery += " AND user_id = ?"
		args = append(args, query.UserID)
	}

	if query.CorrelationID != "" {
		sqlQuery += " AND correlation_id = ?"
		args = append(args, query.CorrelationID)
	}

	if query.Resource != "" {
		sqlQuery += " AND resource = ?"
		args = append(args, query.Resource)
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

	rows, err := r.db.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var events []*Event
	for rows.Next() {
		event := &Event{}
		var metadataJSON string
		var timestamp time.Time

		err := rows.Scan(
			&event.ID,
			&timestamp,
			&event.EventType,
			&event.UserID,
			&event.CorrelationID,
			&event.Operation,
			&event.Resource,
			&event.ResourceType,
			&event.Success,
			&event.Error,
			&metadataJSON,
			&event.IPAddress,
			&event.UserAgent,
			&event.Hash,
		)
		if err != nil {
			return nil, err
		}

		event.Timestamp = timestamp
		if metadataJSON != "" {
			json.Unmarshal([]byte(metadataJSON), &event.Metadata)
		}

		events = append(events, event)
	}

	return events, rows.Err()
}

// Close closes the recorder.
func (r *SQLiteRecorder) Close() error {
	return r.db.Close()
}

