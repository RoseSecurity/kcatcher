// Copyright (c) RoseSecurity
// SPDX-License-Identifier: Apache-2.0

// Package webhook provides webhook integration capabilities for
// notifying external systems of security assessment events.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Event represents a webhook event.
type Event struct {
	Type      string                 `json:"type"`
	Timestamp time.Time              `json:"timestamp"`
	Data      map[string]interface{} `json:"data"`
}

// Client sends webhook events.
type Client struct {
	url     string
	secret  string
	client  *http.Client
	retries int
}

// NewClient creates a new webhook client.
func NewClient(url, secret string) *Client {
	return &Client{
		url:     url,
		secret:  secret,
		client:  &http.Client{Timeout: 10 * time.Second},
		retries: 3,
	}
}

// Send sends a webhook event.
func (c *Client) Send(ctx context.Context, event *Event) error {
	data, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("failed to marshal event: %w", err)
	}

	signature := c.sign(data)

	req, err := http.NewRequestWithContext(ctx, "POST", c.url, bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("failed to create request: %w", err)
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Webhook-Signature", signature)
	req.Header.Set("X-Webhook-Timestamp", fmt.Sprintf("%d", time.Now().Unix()))

	var lastErr error
	for i := 0; i < c.retries; i++ {
		resp, err := c.client.Do(req)
		if err != nil {
			lastErr = err
			time.Sleep(time.Duration(i+1) * time.Second)
			continue
		}
		resp.Body.Close()

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}

		lastErr = fmt.Errorf("webhook returned status %d", resp.StatusCode)
		if resp.StatusCode >= 400 && resp.StatusCode < 500 {
			// Don't retry client errors
			break
		}

		time.Sleep(time.Duration(i+1) * time.Second)
	}

	return lastErr
}

// sign signs the webhook payload.
func (c *Client) sign(data []byte) string {
	if c.secret == "" {
		return ""
	}

	mac := hmac.New(sha256.New, []byte(c.secret))
	mac.Write(data)
	return hex.EncodeToString(mac.Sum(nil))
}

// Manager manages multiple webhook clients.
type Manager struct {
	clients []*Client
}

// NewManager creates a new webhook manager.
func NewManager() *Manager {
	return &Manager{
		clients: make([]*Client, 0),
	}
}

// AddClient adds a webhook client.
func (m *Manager) AddClient(client *Client) {
	m.clients = append(m.clients, client)
}

// Send sends an event to all registered webhooks.
func (m *Manager) Send(ctx context.Context, event *Event) error {
	var lastErr error
	for _, client := range m.clients {
		if err := client.Send(ctx, event); err != nil {
			lastErr = err
		}
	}
	return lastErr
}

