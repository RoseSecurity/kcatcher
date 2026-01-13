// Copyright (c) RoseSecurity
// SPDX-License-Identifier: Apache-2.0

// Package audit provides comprehensive audit trail functionality for regulatory compliance,
// ensuring all security assessments are properly logged and traceable for HIPAA and OSHA requirements.
package audit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"
)

// EventType represents the type of audit event.
type EventType string

const (
	// EventTypeAnalysisStarted indicates an analysis operation started.
	EventTypeAnalysisStarted EventType = "analysis_started"
	// EventTypeAnalysisCompleted indicates an analysis operation completed.
	EventTypeAnalysisCompleted EventType = "analysis_completed"
	// EventTypeAnalysisFailed indicates an analysis operation failed.
	EventTypeAnalysisFailed EventType = "analysis_failed"
	// EventTypeConfigRetrieved indicates configuration was retrieved.
	EventTypeConfigRetrieved EventType = "config_retrieved"
	// EventTypeACLRetrieved indicates ACLs were retrieved.
	EventTypeACLRetrieved EventType = "acl_retrieved"
	// EventTypeMessageSampled indicates messages were sampled.
	EventTypeMessageSampled EventType = "message_sampled"
	// EventTypeReportGenerated indicates a report was generated.
	EventTypeReportGenerated EventType = "report_generated"
	// EventTypeAccessGranted indicates access was granted.
	EventTypeAccessGranted EventType = "access_granted"
	// EventTypeAccessDenied indicates access was denied.
	EventTypeAccessDenied EventType = "access_denied"
	// EventTypeConfigurationChanged indicates configuration was changed.
	EventTypeConfigurationChanged EventType = "configuration_changed"
)

// Event represents an audit event.
type Event struct {
	ID            string                 `json:"id"`
	Timestamp     time.Time              `json:"timestamp"`
	EventType     EventType              `json:"event_type"`
	UserID        string                 `json:"user_id,omitempty"`
	CorrelationID string                 `json:"correlation_id,omitempty"`
	Operation     string                 `json:"operation,omitempty"`
	Resource      string                 `json:"resource,omitempty"`
	ResourceType  string                 `json:"resource_type,omitempty"`
	Success       bool                   `json:"success"`
	Error         string                 `json:"error,omitempty"`
	Metadata      map[string]interface{} `json:"metadata,omitempty"`
	IPAddress     string                 `json:"ip_address,omitempty"`
	UserAgent     string                 `json:"user_agent,omitempty"`
	Hash          string                 `json:"hash"` // Integrity hash for tamper detection
}

// Recorder records audit events.
type Recorder interface {
	Record(ctx context.Context, event *Event) error
	Query(ctx context.Context, query *Query) ([]*Event, error)
	Close() error
}

// Query represents a query for audit events.
type Query struct {
	EventTypes    []EventType  `json:"event_types,omitempty"`
	UserID        string       `json:"user_id,omitempty"`
	CorrelationID string       `json:"correlation_id,omitempty"`
	Resource      string       `json:"resource,omitempty"`
	StartTime     *time.Time   `json:"start_time,omitempty"`
	EndTime       *time.Time   `json:"end_time,omitempty"`
	Limit         int          `json:"limit,omitempty"`
	Offset        int          `json:"offset,omitempty"`
}

// NewEvent creates a new audit event.
func NewEvent(eventType EventType) *Event {
	event := &Event{
		ID:        generateID(),
		Timestamp: time.Now().UTC(),
		EventType: eventType,
		Metadata:  make(map[string]interface{}),
	}
	return event
}

// WithUserID sets the user ID.
func (e *Event) WithUserID(userID string) *Event {
	e.UserID = userID
	return e
}

// WithCorrelationID sets the correlation ID.
func (e *Event) WithCorrelationID(correlationID string) *Event {
	e.CorrelationID = correlationID
	return e
}

// WithOperation sets the operation name.
func (e *Event) WithOperation(operation string) *Event {
	e.Operation = operation
	return e
}

// WithResource sets the resource information.
func (e *Event) WithResource(resourceType, resource string) *Event {
	e.ResourceType = resourceType
	e.Resource = resource
	return e
}

// WithSuccess sets the success status.
func (e *Event) WithSuccess(success bool) *Event {
	e.Success = success
	return e
}

// WithError sets the error message.
func (e *Event) WithError(err error) *Event {
	if err != nil {
		e.Error = err.Error()
		e.Success = false
	}
	return e
}

// WithMetadata adds metadata.
func (e *Event) WithMetadata(key string, value interface{}) *Event {
	if e.Metadata == nil {
		e.Metadata = make(map[string]interface{})
	}
	e.Metadata[key] = value
	return e
}

// WithIPAddress sets the IP address.
func (e *Event) WithIPAddress(ip string) *Event {
	e.IPAddress = ip
	return e
}

// WithUserAgent sets the user agent.
func (e *Event) WithUserAgent(ua string) *Event {
	e.UserAgent = ua
	return e
}

// Finalize finalizes the event and computes the integrity hash.
func (e *Event) Finalize() *Event {
	// Compute integrity hash for tamper detection
	// This ensures audit logs cannot be modified without detection
	data, _ := json.Marshal(e)
	hash := sha256.Sum256(data)
	e.Hash = hex.EncodeToString(hash[:])
	return e
}

// Verify verifies the integrity hash of the event.
func (e *Event) Verify() bool {
	hash := e.Hash
	e.Hash = ""
	data, _ := json.Marshal(e)
	computedHash := sha256.Sum256(data)
	computedHashStr := hex.EncodeToString(computedHash[:])
	e.Hash = hash
	return hash == computedHashStr
}

// generateID generates a unique event ID.
func generateID() string {
	return fmt.Sprintf("audit_%d_%x", time.Now().UnixNano(), time.Now().UnixNano()%1000000)
}

// DefaultRecorder is the default audit recorder.
var DefaultRecorder Recorder

// InitDefaultRecorder initializes the default audit recorder.
func InitDefaultRecorder(recorder Recorder) {
	DefaultRecorder = recorder
}

// Record records an audit event using the default recorder.
func Record(ctx context.Context, event *Event) error {
	if DefaultRecorder == nil {
		return fmt.Errorf("audit recorder not initialized")
	}
	event.Finalize()
	return DefaultRecorder.Record(ctx, event)
}

// Query queries audit events using the default recorder.
func Query(ctx context.Context, query *Query) ([]*Event, error) {
	if DefaultRecorder == nil {
		return nil, fmt.Errorf("audit recorder not initialized")
	}
	return DefaultRecorder.Query(ctx, query)
}

