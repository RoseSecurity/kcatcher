// Copyright (c) RoseSecurity
// SPDX-License-Identifier: Apache-2.0

// Package logging provides enterprise-grade structured logging with multiple backends,
// ensuring comprehensive audit trails for regulatory compliance including HIPAA and OSHA requirements.
package logging

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"time"
)

// Level represents the log level.
type Level int

const (
	// LevelDebug is for detailed debugging information.
	LevelDebug Level = iota
	// LevelInfo is for general informational messages.
	LevelInfo
	// LevelWarn is for warning messages that may require attention.
	LevelWarn
	// LevelError is for error conditions that need investigation.
	LevelError
	// LevelFatal is for critical errors that cause the application to exit.
	LevelFatal
)

// String returns the string representation of the log level.
func (l Level) String() string {
	switch l {
	case LevelDebug:
		return "DEBUG"
	case LevelInfo:
		return "INFO"
	case LevelWarn:
		return "WARN"
	case LevelError:
		return "ERROR"
	case LevelFatal:
		return "FATAL"
	default:
		return "UNKNOWN"
	}
}

// Logger is the main logging interface.
type Logger interface {
	Debug(ctx context.Context, msg string, fields ...Field)
	Info(ctx context.Context, msg string, fields ...Field)
	Warn(ctx context.Context, msg string, fields ...Field)
	Error(ctx context.Context, msg string, fields ...Field)
	Fatal(ctx context.Context, msg string, fields ...Field)
	WithFields(fields ...Field) Logger
	WithContext(ctx context.Context) Logger
	SetLevel(level Level)
	GetLevel() Level
}

// Field represents a key-value pair in structured logging.
type Field struct {
	Key   string
	Value interface{}
}

// String creates a string field.
func String(key, value string) Field {
	return Field{Key: key, Value: value}
}

// Int creates an integer field.
func Int(key string, value int) Field {
	return Field{Key: key, Value: value}
}

// Int64 creates an int64 field.
func Int64(key string, value int64) Field {
	return Field{Key: key, Value: value}
}

// Float64 creates a float64 field.
func Float64(key string, value float64) Field {
	return Field{Key: key, Value: value}
}

// Bool creates a boolean field.
func Bool(key string, value bool) Field {
	return Field{Key: key, Value: value}
}

// Error creates an error field.
func Error(err error) Field {
	return Field{Key: "error", Value: err.Error()}
}

// Timestamp creates a timestamp field.
func Timestamp(t time.Time) Field {
	return Field{Key: "timestamp", Value: t.Format(time.RFC3339Nano)}
}

// Duration creates a duration field.
func Duration(d time.Duration) Field {
	return Field{Key: "duration", Value: d.String()}
}

// Any creates a field with any value.
func Any(key string, value interface{}) Field {
	return Field{Key: key, Value: value}
}

// CorrelationID creates a correlation ID field for request tracing.
func CorrelationID(id string) Field {
	return Field{Key: "correlation_id", Value: id}
}

// UserID creates a user ID field for audit purposes.
func UserID(id string) Field {
	return Field{Key: "user_id", Value: id}
}

// Operation creates an operation name field.
func Operation(op string) Field {
	return Field{Key: "operation", Value: op}
}

// Resource creates a resource identifier field.
func Resource(resource string) Field {
	return Field{Key: "resource", Value: resource}
}

// Component creates a component name field.
func Component(component string) Field {
	return Field{Key: "component", Value: component}
}

// Backend is the interface for log backends.
type Backend interface {
	Write(entry *LogEntry) error
	Close() error
}

// LogEntry represents a single log entry.
type LogEntry struct {
	Timestamp   time.Time              `json:"timestamp"`
	Level       string                 `json:"level"`
	Message     string                 `json:"message"`
	Fields      map[string]interface{} `json:"fields,omitempty"`
	Caller      string                 `json:"caller,omitempty"`
	CorrelationID string               `json:"correlation_id,omitempty"`
	UserID      string                 `json:"user_id,omitempty"`
	Operation   string                 `json:"operation,omitempty"`
	Component   string                 `json:"component,omitempty"`
}

// defaultLogger is the default logger instance.
type defaultLogger struct {
	level    Level
	fields   []Field
	backends []Backend
	mu       sync.RWMutex
}

// NewLogger creates a new logger with the specified backends.
func NewLogger(level Level, backends ...Backend) Logger {
	return &defaultLogger{
		level:    level,
		backends: backends,
		fields:   make([]Field, 0),
	}
}

// SetLevel sets the minimum log level.
func (l *defaultLogger) SetLevel(level Level) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.level = level
}

// GetLevel returns the current log level.
func (l *defaultLogger) GetLevel() Level {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return l.level
}

// WithFields returns a new logger with additional fields.
func (l *defaultLogger) WithFields(fields ...Field) Logger {
	l.mu.RLock()
	defer l.mu.RUnlock()
	return &defaultLogger{
		level:    l.level,
		backends: l.backends,
		fields:   append(l.fields, fields...),
	}
}

// WithContext returns a new logger with context fields extracted.
func (l *defaultLogger) WithContext(ctx context.Context) Logger {
	fields := l.fields
	if correlationID := getCorrelationID(ctx); correlationID != "" {
		fields = append(fields, CorrelationID(correlationID))
	}
	if userID := getUserID(ctx); userID != "" {
		fields = append(fields, UserID(userID))
	}
	if operation := getOperation(ctx); operation != "" {
		fields = append(fields, Operation(operation))
	}
	if component := getComponent(ctx); component != "" {
		fields = append(fields, Component(component))
	}
	return &defaultLogger{
		level:    l.level,
		backends: l.backends,
		fields:   fields,
	}
}

// Debug logs a debug message.
func (l *defaultLogger) Debug(ctx context.Context, msg string, fields ...Field) {
	l.log(ctx, LevelDebug, msg, fields...)
}

// Info logs an info message.
func (l *defaultLogger) Info(ctx context.Context, msg string, fields ...Field) {
	l.log(ctx, LevelInfo, msg, fields...)
}

// Warn logs a warning message.
func (l *defaultLogger) Warn(ctx context.Context, msg string, fields ...Field) {
	l.log(ctx, LevelWarn, msg, fields...)
}

// Error logs an error message.
func (l *defaultLogger) Error(ctx context.Context, msg string, fields ...Field) {
	l.log(ctx, LevelError, msg, fields...)
}

// Fatal logs a fatal message and exits the application.
func (l *defaultLogger) Fatal(ctx context.Context, msg string, fields ...Field) {
	l.log(ctx, LevelFatal, msg, fields...)
	os.Exit(1)
}

// log writes a log entry.
func (l *defaultLogger) log(ctx context.Context, level Level, msg string, fields ...Field) {
	if level < l.GetLevel() {
		return
	}

	// Get caller information
	_, file, line, ok := runtime.Caller(3)
	caller := ""
	if ok {
		caller = fmt.Sprintf("%s:%d", file, line)
	}

	// Collect all fields
	allFields := make([]Field, 0, len(l.fields)+len(fields))
	allFields = append(allFields, l.fields...)
	allFields = append(allFields, fields...)

	// Extract context fields
	if correlationID := getCorrelationID(ctx); correlationID != "" {
		allFields = append(allFields, CorrelationID(correlationID))
	}
	if userID := getUserID(ctx); userID != "" {
		allFields = append(allFields, UserID(userID))
	}
	if operation := getOperation(ctx); operation != "" {
		allFields = append(allFields, Operation(operation))
	}
	if component := getComponent(ctx); component != "" {
		allFields = append(allFields, Component(component))
	}

	// Build field map
	fieldMap := make(map[string]interface{})
	var correlationID, userID, operation, component string
	for _, field := range allFields {
		switch field.Key {
		case "correlation_id":
			correlationID = fmt.Sprintf("%v", field.Value)
		case "user_id":
			userID = fmt.Sprintf("%v", field.Value)
		case "operation":
			operation = fmt.Sprintf("%v", field.Value)
		case "component":
			component = fmt.Sprintf("%v", field.Value)
		default:
			fieldMap[field.Key] = field.Value
		}
	}

	entry := &LogEntry{
		Timestamp:      time.Now().UTC(),
		Level:          level.String(),
		Message:        msg,
		Fields:         fieldMap,
		Caller:         caller,
		CorrelationID:  correlationID,
		UserID:         userID,
		Operation:      operation,
		Component:      component,
	}

	// Write to all backends
	l.mu.RLock()
	backends := l.backends
	l.mu.RUnlock()

	for _, backend := range backends {
		if err := backend.Write(entry); err != nil {
			// Fallback to stderr if backend fails
			fmt.Fprintf(os.Stderr, "Failed to write log: %v\n", err)
		}
	}
}

// contextKey is a type for context keys.
type contextKey string

const (
	correlationIDKey contextKey = "correlation_id"
	userIDKey        contextKey = "user_id"
	operationKey     contextKey = "operation"
	componentKey     contextKey = "component"
)

// WithCorrelationID adds a correlation ID to the context.
func WithCorrelationID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, correlationIDKey, id)
}

// WithUserID adds a user ID to the context for audit purposes.
func WithUserID(ctx context.Context, id string) context.Context {
	return context.WithValue(ctx, userIDKey, id)
}

// WithOperation adds an operation name to the context.
func WithOperation(ctx context.Context, op string) context.Context {
	return context.WithValue(ctx, operationKey, op)
}

// WithComponent adds a component name to the context.
func WithComponent(ctx context.Context, component string) context.Context {
	return context.WithValue(ctx, componentKey, component)
}

func getCorrelationID(ctx context.Context) string {
	if id, ok := ctx.Value(correlationIDKey).(string); ok {
		return id
	}
	return ""
}

func getUserID(ctx context.Context) string {
	if id, ok := ctx.Value(userIDKey).(string); ok {
		return id
	}
	return ""
}

func getOperation(ctx context.Context) string {
	if op, ok := ctx.Value(operationKey).(string); ok {
		return op
	}
	return ""
}

func getComponent(ctx context.Context) string {
	if component, ok := ctx.Value(componentKey).(string); ok {
		return component
	}
	return ""
}

// Global logger instance
var globalLogger Logger

// InitGlobalLogger initializes the global logger.
func InitGlobalLogger(level Level, backends ...Backend) {
	globalLogger = NewLogger(level, backends...)
}

// GetGlobalLogger returns the global logger.
func GetGlobalLogger() Logger {
	if globalLogger == nil {
		// Default to stdout backend if not initialized
		globalLogger = NewLogger(LevelInfo, NewWriterBackend(os.Stdout))
	}
	return globalLogger
}

// Debug logs a debug message using the global logger.
func Debug(ctx context.Context, msg string, fields ...Field) {
	GetGlobalLogger().WithContext(ctx).Debug(ctx, msg, fields...)
}

// Info logs an info message using the global logger.
func Info(ctx context.Context, msg string, fields ...Field) {
	GetGlobalLogger().WithContext(ctx).Info(ctx, msg, fields...)
}

// Warn logs a warning message using the global logger.
func Warn(ctx context.Context, msg string, fields ...Field) {
	GetGlobalLogger().WithContext(ctx).Warn(ctx, msg, fields...)
}

// Error logs an error message using the global logger.
func Error(ctx context.Context, msg string, fields ...Field) {
	GetGlobalLogger().WithContext(ctx).Error(ctx, msg, fields...)
}

// Fatal logs a fatal message using the global logger and exits.
func Fatal(ctx context.Context, msg string, fields ...Field) {
	GetGlobalLogger().WithContext(ctx).Fatal(ctx, msg, fields...)
}

