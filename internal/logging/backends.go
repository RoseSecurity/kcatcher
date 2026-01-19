// Copyright (c) RoseSecurity
// SPDX-License-Identifier: Apache-2.0

package logging

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// WriterBackend writes logs to an io.Writer.
type WriterBackend struct {
	writer io.Writer
	mu     sync.Mutex
}

// NewWriterBackend creates a new writer backend.
func NewWriterBackend(writer io.Writer) *WriterBackend {
	return &WriterBackend{writer: writer}
}

// Write writes a log entry.
func (b *WriterBackend) Write(entry *LogEntry) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	data, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("failed to marshal log entry: %w", err)
	}

	data = append(data, '\n')
	_, err = b.writer.Write(data)
	return err
}

// Close closes the backend.
func (b *WriterBackend) Close() error {
	if closer, ok := b.writer.(io.Closer); ok {
		return closer.Close()
	}
	return nil
}

// FileBackend writes logs to a file with rotation support.
type FileBackend struct {
	filePath   string
	file       *os.File
	maxSize    int64
	maxFiles   int
	currentSize int64
	mu         sync.Mutex
}

// NewFileBackend creates a new file backend.
func NewFileBackend(filePath string, maxSize int64, maxFiles int) (*FileBackend, error) {
	// Ensure directory exists
	if err := os.MkdirAll(filepath.Dir(filePath), 0755); err != nil {
		return nil, fmt.Errorf("failed to create log directory: %w", err)
	}

	file, err := os.OpenFile(filePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil, fmt.Errorf("failed to open log file: %w", err)
	}

	info, err := file.Stat()
	if err != nil {
		file.Close()
		return nil, fmt.Errorf("failed to stat log file: %w", err)
	}

	return &FileBackend{
		filePath:    filePath,
		file:        file,
		maxSize:     maxSize,
		maxFiles:    maxFiles,
		currentSize: info.Size(),
	}, nil
}

// Write writes a log entry.
func (b *FileBackend) Write(entry *LogEntry) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	data, err := json.Marshal(entry)
	if err != nil {
		return fmt.Errorf("failed to marshal log entry: %w", err)
	}

	data = append(data, '\n')
	n, err := b.file.Write(data)
	if err != nil {
		return fmt.Errorf("failed to write to log file: %w", err)
	}

	b.currentSize += int64(n)

	// Rotate if needed
	if b.currentSize >= b.maxSize {
		if err := b.rotate(); err != nil {
			return fmt.Errorf("failed to rotate log file: %w", err)
		}
	}

	return nil
}

// rotate rotates the log file.
func (b *FileBackend) rotate() error {
	if err := b.file.Close(); err != nil {
		return err
	}

	// Rotate existing files
	for i := b.maxFiles - 1; i > 0; i-- {
		oldPath := fmt.Sprintf("%s.%d", b.filePath, i)
		newPath := fmt.Sprintf("%s.%d", b.filePath, i+1)
		if _, err := os.Stat(oldPath); err == nil {
			if err := os.Rename(oldPath, newPath); err != nil {
				return err
			}
		}
	}

	// Move current file to .1
	backupPath := fmt.Sprintf("%s.1", b.filePath)
	if _, err := os.Stat(b.filePath); err == nil {
		if err := os.Rename(b.filePath, backupPath); err != nil {
			return err
		}
	}

	// Create new file
	file, err := os.OpenFile(b.filePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return err
	}

	b.file = file
	b.currentSize = 0
	return nil
}

// Close closes the backend.
func (b *FileBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.file != nil {
		return b.file.Close()
	}
	return nil
}

// SyslogBackend writes logs to syslog (simplified implementation).
type SyslogBackend struct {
	writer io.Writer
	mu     sync.Mutex
}

// NewSyslogBackend creates a new syslog backend.
func NewSyslogBackend() (*SyslogBackend, error) {
	// In a real implementation, this would connect to syslog
	// For now, we'll use stderr as a fallback
	return &SyslogBackend{writer: os.Stderr}, nil
}

// Write writes a log entry.
func (b *SyslogBackend) Write(entry *LogEntry) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	// Format as syslog message
	msg := fmt.Sprintf("<%d>%s %s %s[%d]: %s\n",
		b.priority(entry.Level),
		entry.Timestamp.Format(time.Stamp),
		"kcatcher",
		"kcatcher",
		os.Getpid(),
		entry.Message)

	_, err := b.writer.Write([]byte(msg))
	return err
}

// priority converts log level to syslog priority.
func (b *SyslogBackend) priority(level string) int {
	switch level {
	case "DEBUG":
		return 7 // LOG_DEBUG
	case "INFO":
		return 6 // LOG_INFO
	case "WARN":
		return 4 // LOG_WARNING
	case "ERROR":
		return 3 // LOG_ERR
	case "FATAL":
		return 2 // LOG_CRIT
	default:
		return 6 // LOG_INFO
	}
}

// Close closes the backend.
func (b *SyslogBackend) Close() error {
	return nil
}

// MultiBackend writes to multiple backends.
type MultiBackend struct {
	backends []Backend
}

// NewMultiBackend creates a new multi-backend.
func NewMultiBackend(backends ...Backend) *MultiBackend {
	return &MultiBackend{backends: backends}
}

// Write writes to all backends.
func (b *MultiBackend) Write(entry *LogEntry) error {
	var lastErr error
	for _, backend := range b.backends {
		if err := backend.Write(entry); err != nil {
			lastErr = err
		}
	}
	return lastErr
}

// Close closes all backends.
func (b *MultiBackend) Close() error {
	var lastErr error
	for _, backend := range b.backends {
		if err := backend.Close(); err != nil {
			lastErr = err
		}
	}
	return lastErr
}

