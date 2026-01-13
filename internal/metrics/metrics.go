// Copyright (c) RoseSecurity
// SPDX-License-Identifier: Apache-2.0

// Package metrics provides comprehensive metrics collection and export capabilities
// for monitoring and observability in enterprise environments.
package metrics

import (
	"context"
	"sync"
	"sync/atomic"
	"time"
)

// MetricType represents the type of metric.
type MetricType string

const (
	// MetricTypeCounter is a counter metric.
	MetricTypeCounter MetricType = "counter"
	// MetricTypeGauge is a gauge metric.
	MetricTypeGauge MetricType = "gauge"
	// MetricTypeHistogram is a histogram metric.
	MetricTypeHistogram MetricType = "histogram"
	// MetricTypeSummary is a summary metric.
	MetricTypeSummary MetricType = "summary"
)

// Metric represents a metric.
type Metric struct {
	Name      string            `json:"name"`
	Type      MetricType        `json:"type"`
	Value     float64           `json:"value"`
	Labels    map[string]string `json:"labels,omitempty"`
	Timestamp time.Time         `json:"timestamp"`
}

// Collector collects metrics.
type Collector interface {
	Counter(name string, labels map[string]string) Counter
	Gauge(name string, labels map[string]string) Gauge
	Histogram(name string, labels map[string]string) Histogram
	Summary(name string, labels map[string]string) Summary
	Collect() []Metric
	Reset()
}

// Counter is a counter metric.
type Counter interface {
	Inc()
	Add(delta float64)
	Value() float64
}

// Gauge is a gauge metric.
type Gauge interface {
	Set(value float64)
	Inc()
	Dec()
	Add(delta float64)
	Sub(delta float64)
	Value() float64
}

// Histogram is a histogram metric.
type Histogram interface {
	Observe(value float64)
}

// Summary is a summary metric.
type Summary interface {
	Observe(value float64)
}

// DefaultCollector is the default metrics collector.
type DefaultCollector struct {
	counters   map[string]*counterMetric
	gauges     map[string]*gaugeMetric
	histograms map[string]*histogramMetric
	summaries  map[string]*summaryMetric
	mu         sync.RWMutex
}

// NewCollector creates a new metrics collector.
func NewCollector() *DefaultCollector {
	return &DefaultCollector{
		counters:   make(map[string]*counterMetric),
		gauges:     make(map[string]*gaugeMetric),
		histograms: make(map[string]*histogramMetric),
		summaries:  make(map[string]*summaryMetric),
	}
}

// Counter returns or creates a counter metric.
func (c *DefaultCollector) Counter(name string, labels map[string]string) Counter {
	key := metricKey(name, labels)
	c.mu.Lock()
	defer c.mu.Unlock()
	if counter, ok := c.counters[key]; ok {
		return counter
	}
	counter := &counterMetric{name: name, labels: labels}
	c.counters[key] = counter
	return counter
}

// Gauge returns or creates a gauge metric.
func (c *DefaultCollector) Gauge(name string, labels map[string]string) Gauge {
	key := metricKey(name, labels)
	c.mu.Lock()
	defer c.mu.Unlock()
	if gauge, ok := c.gauges[key]; ok {
		return gauge
	}
	gauge := &gaugeMetric{name: name, labels: labels}
	c.gauges[key] = gauge
	return gauge
}

// Histogram returns or creates a histogram metric.
func (c *DefaultCollector) Histogram(name string, labels map[string]string) Histogram {
	key := metricKey(name, labels)
	c.mu.Lock()
	defer c.mu.Unlock()
	if histogram, ok := c.histograms[key]; ok {
		return histogram
	}
	histogram := &histogramMetric{name: name, labels: labels, buckets: make([]float64, 0)}
	c.histograms[key] = histogram
	return histogram
}

// Summary returns or creates a summary metric.
func (c *DefaultCollector) Summary(name string, labels map[string]string) Summary {
	key := metricKey(name, labels)
	c.mu.Lock()
	defer c.mu.Unlock()
	if summary, ok := c.summaries[key]; ok {
		return summary
	}
	summary := &summaryMetric{name: name, labels: labels, values: make([]float64, 0)}
	c.summaries[key] = summary
	return summary
}

// Collect collects all metrics.
func (c *DefaultCollector) Collect() []Metric {
	c.mu.RLock()
	defer c.mu.RUnlock()

	metrics := make([]Metric, 0)

	for _, counter := range c.counters {
		metrics = append(metrics, Metric{
			Name:      counter.name,
			Type:      MetricTypeCounter,
			Value:     counter.Value(),
			Labels:    counter.labels,
			Timestamp: time.Now(),
		})
	}

	for _, gauge := range c.gauges {
		metrics = append(metrics, Metric{
			Name:      gauge.name,
			Type:      MetricTypeGauge,
			Value:     gauge.Value(),
			Labels:    gauge.labels,
			Timestamp: time.Now(),
		})
	}

	return metrics
}

// Reset resets all metrics.
func (c *DefaultCollector) Reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.counters = make(map[string]*counterMetric)
	c.gauges = make(map[string]*gaugeMetric)
	c.histograms = make(map[string]*histogramMetric)
	c.summaries = make(map[string]*summaryMetric)
}

func metricKey(name string, labels map[string]string) string {
	key := name
	for k, v := range labels {
		key += ":" + k + "=" + v
	}
	return key
}

// counterMetric implements Counter.
type counterMetric struct {
	name   string
	labels map[string]string
	value  atomic.Uint64
}

func (c *counterMetric) Inc() {
	c.Add(1)
}

func (c *counterMetric) Add(delta float64) {
	for {
		old := c.value.Load()
		new := old + uint64(delta)
		if c.value.CompareAndSwap(old, new) {
			return
		}
	}
}

func (c *counterMetric) Value() float64 {
	return float64(c.value.Load())
}

// gaugeMetric implements Gauge.
type gaugeMetric struct {
	name   string
	labels map[string]string
	value  atomic.Uint64
}

func (g *gaugeMetric) Set(value float64) {
	g.value.Store(uint64(value))
}

func (g *gaugeMetric) Inc() {
	g.Add(1)
}

func (g *gaugeMetric) Dec() {
	g.Sub(1)
}

func (g *gaugeMetric) Add(delta float64) {
	for {
		old := g.value.Load()
		new := old + uint64(delta)
		if g.value.CompareAndSwap(old, new) {
			return
		}
	}
}

func (g *gaugeMetric) Sub(delta float64) {
	for {
		old := g.value.Load()
		new := old - uint64(delta)
		if g.value.CompareAndSwap(old, new) {
			return
		}
	}
}

func (g *gaugeMetric) Value() float64 {
	return float64(g.value.Load())
}

// histogramMetric implements Histogram.
type histogramMetric struct {
	name    string
	labels  map[string]string
	buckets []float64
	mu      sync.Mutex
}

func (h *histogramMetric) Observe(value float64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.buckets = append(h.buckets, value)
}

// summaryMetric implements Summary.
type summaryMetric struct {
	name   string
	labels map[string]string
	values []float64
	mu     sync.Mutex
}

func (s *summaryMetric) Observe(value float64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.values = append(s.values, value)
}

// Global collector instance
var globalCollector Collector

// InitGlobalCollector initializes the global metrics collector.
func InitGlobalCollector(collector Collector) {
	globalCollector = collector
}

// GetGlobalCollector returns the global metrics collector.
func GetGlobalCollector() Collector {
	if globalCollector == nil {
		globalCollector = NewCollector()
	}
	return globalCollector
}

// Counter returns a counter from the global collector.
func Counter(name string, labels map[string]string) Counter {
	return GetGlobalCollector().Counter(name, labels)
}

// Gauge returns a gauge from the global collector.
func Gauge(name string, labels map[string]string) Gauge {
	return GetGlobalCollector().Gauge(name, labels)
}

// Histogram returns a histogram from the global collector.
func Histogram(name string, labels map[string]string) Histogram {
	return GetGlobalCollector().Histogram(name, labels)
}

// Summary returns a summary from the global collector.
func Summary(name string, labels map[string]string) Summary {
	return GetGlobalCollector().Summary(name, labels)
}

// Common metrics
var (
	AnalysisDuration = func() Histogram {
		return Histogram("kcatcher_analysis_duration_seconds", nil)
	}
	AnalysisCount = func() Counter {
		return Counter("kcatcher_analysis_total", nil)
	}
	FindingsCount = func(severity string) Counter {
		return Counter("kcatcher_findings_total", map[string]string{"severity": severity})
	}
	BrokerConnections = func() Gauge {
		return Gauge("kcatcher_broker_connections", nil)
	}
	ErrorsTotal = func() Counter {
		return Counter("kcatcher_errors_total", nil)
	}
)

