// Copyright (c) RoseSecurity
// SPDX-License-Identifier: Apache-2.0

// Package credentials provides secure credential management with support
// for multiple backends including HashiCorp Vault and AWS Secrets Manager.
package credentials

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"sync"
)

// Credential represents a stored credential.
type Credential struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

// Manager manages credentials.
type Manager interface {
	Get(ctx context.Context, key string) (string, error)
	Set(ctx context.Context, key, value string) error
	Delete(ctx context.Context, key string) error
	List(ctx context.Context) ([]string, error)
}

// InMemoryManager stores credentials in memory (encrypted).
type InMemoryManager struct {
	credentials map[string]string
	encryptionKey []byte
	mu sync.RWMutex
}

// NewInMemoryManager creates a new in-memory credential manager.
func NewInMemoryManager(encryptionKey []byte) (*InMemoryManager, error) {
	if len(encryptionKey) != 32 {
		return nil, fmt.Errorf("encryption key must be 32 bytes")
	}

	return &InMemoryManager{
		credentials: make(map[string]string),
		encryptionKey: encryptionKey,
	}, nil
}

// Get retrieves a credential.
func (m *InMemoryManager) Get(ctx context.Context, key string) (string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	encrypted, ok := m.credentials[key]
	if !ok {
		return "", fmt.Errorf("credential not found: %s", key)
	}

	return m.decrypt(encrypted)
}

// Set stores a credential.
func (m *InMemoryManager) Set(ctx context.Context, key, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	encrypted, err := m.encrypt(value)
	if err != nil {
		return err
	}

	m.credentials[key] = encrypted
	return nil
}

// Delete deletes a credential.
func (m *InMemoryManager) Delete(ctx context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	delete(m.credentials, key)
	return nil
}

// List lists all credential keys.
func (m *InMemoryManager) List(ctx context.Context) ([]string, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	keys := make([]string, 0, len(m.credentials))
	for key := range m.credentials {
		keys = append(keys, key)
	}
	return keys, nil
}

// encrypt encrypts a value.
func (m *InMemoryManager) encrypt(plaintext string) (string, error) {
	block, err := aes.NewCipher(m.encryptionKey)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	ciphertext := gcm.Seal(nonce, nonce, []byte(plaintext), nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// decrypt decrypts a value.
func (m *InMemoryManager) decrypt(ciphertext string) (string, error) {
	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(m.encryptionKey)
	if err != nil {
		return "", err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return "", fmt.Errorf("ciphertext too short")
	}

	nonce, ciphertext := data[:nonceSize], data[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return "", err
	}

	return string(plaintext), nil
}

