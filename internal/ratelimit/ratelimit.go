// Copyright (c) RoseSecurity
// SPDX-License-Identifier: Apache-2.0

// Package ratelimit provides rate limiting and backpressure handling
// to prevent overwhelming Kafka clusters during security assessments.
package ratelimit

import (
	"context"
	"sync"
	"time"
)

// Limiter limits the rate of operations.
type Limiter interface {
	Allow(ctx context.Context) bool
	Wait(ctx context.Context) error
	Reserve() *Reservation
}

// Reservation represents a rate limit reservation.
type Reservation struct {
	OK        bool
	Delay     time.Duration
	Tokens    int
	TimeToAct time.Time
}

// Cancel cancels the reservation.
func (r *Reservation) Cancel() {}

// TokenBucket implements a token bucket rate limiter.
type TokenBucket struct {
	capacity    int
	tokens      int
	refillRate  time.Duration
	lastRefill  time.Time
	mu          sync.Mutex
}

// NewTokenBucket creates a new token bucket limiter.
func NewTokenBucket(capacity int, refillRate time.Duration) *TokenBucket {
	return &TokenBucket{
		capacity:   capacity,
		tokens:     capacity,
		refillRate: refillRate,
		lastRefill: time.Now(),
	}
}

// Allow checks if a request is allowed.
func (tb *TokenBucket) Allow(ctx context.Context) bool {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	tb.refill()
	if tb.tokens > 0 {
		tb.tokens--
		return true
	}
	return false
}

// Wait waits until a token is available.
func (tb *TokenBucket) Wait(ctx context.Context) error {
	for {
		if tb.Allow(ctx) {
			return nil
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(tb.refillRate):
			// Continue loop
		}
	}
}

// Reserve reserves a token.
func (tb *TokenBucket) Reserve() *Reservation {
	tb.mu.Lock()
	defer tb.mu.Unlock()

	tb.refill()
	if tb.tokens > 0 {
		tb.tokens--
		return &Reservation{
			OK:     true,
			Tokens: 1,
		}
	}

	delay := tb.refillRate
	return &Reservation{
		OK:     false,
		Delay:  delay,
		Tokens: 0,
	}
}

// refill refills tokens based on elapsed time.
func (tb *TokenBucket) refill() {
	now := time.Now()
	elapsed := now.Sub(tb.lastRefill)
	tokensToAdd := int(elapsed / tb.refillRate)

	if tokensToAdd > 0 {
		tb.tokens = min(tb.capacity, tb.tokens+tokensToAdd)
		tb.lastRefill = now
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// CircuitBreaker implements a circuit breaker pattern.
type CircuitBreaker struct {
	maxFailures int
	resetTimeout time.Duration
	failures    int
	lastFailure time.Time
	state       State
	mu          sync.Mutex
}

// State represents the circuit breaker state.
type State int

const (
	StateClosed State = iota
	StateOpen
	StateHalfOpen
)

// NewCircuitBreaker creates a new circuit breaker.
func NewCircuitBreaker(maxFailures int, resetTimeout time.Duration) *CircuitBreaker {
	return &CircuitBreaker{
		maxFailures: maxFailures,
		resetTimeout: resetTimeout,
		state:       StateClosed,
	}
}

// Allow checks if a request is allowed.
func (cb *CircuitBreaker) Allow(ctx context.Context) bool {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	switch cb.state {
	case StateClosed:
		return true
	case StateOpen:
		if time.Since(cb.lastFailure) > cb.resetTimeout {
			cb.state = StateHalfOpen
			return true
		}
		return false
	case StateHalfOpen:
		return true
	default:
		return false
	}
}

// RecordSuccess records a successful operation.
func (cb *CircuitBreaker) RecordSuccess() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	if cb.state == StateHalfOpen {
		cb.state = StateClosed
		cb.failures = 0
	}
}

// RecordFailure records a failed operation.
func (cb *CircuitBreaker) RecordFailure() {
	cb.mu.Lock()
	defer cb.mu.Unlock()

	cb.failures++
	cb.lastFailure = time.Now()

	if cb.failures >= cb.maxFailures {
		cb.state = StateOpen
	}
}

// Wait is not implemented for circuit breaker.
func (cb *CircuitBreaker) Wait(ctx context.Context) error {
	return nil
}

// Reserve is not implemented for circuit breaker.
func (cb *CircuitBreaker) Reserve() *Reservation {
	return &Reservation{OK: cb.Allow(context.Background())}
}

