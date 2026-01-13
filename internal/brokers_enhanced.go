// Copyright (c) RoseSecurity
// SPDX-License-Identifier: Apache-2.0

package internal

import (
	"context"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/RoseSecurity/kcatcher/internal/analyzer"
	"github.com/RoseSecurity/kcatcher/internal/audit"
	"github.com/RoseSecurity/kcatcher/internal/compliance"
	"github.com/RoseSecurity/kcatcher/internal/integration"
	"github.com/RoseSecurity/kcatcher/internal/kafka"
	"github.com/RoseSecurity/kcatcher/internal/logging"
	"github.com/RoseSecurity/kcatcher/internal/metrics"
	"github.com/RoseSecurity/kcatcher/internal/output"
	"github.com/RoseSecurity/kcatcher/internal/storage"
	"github.com/RoseSecurity/kcatcher/pkg/utils"
	"github.com/spf13/cobra"
)

// EnterpriseManager holds the enterprise integration manager.
var EnterpriseManager *integration.Manager

// EnumerateBrokersEnhanced is the enhanced version with enterprise features.
func EnumerateBrokersEnhanced(cmd *cobra.Command, args []string) error {
	startTime := time.Now()
	correlationID := generateCorrelationID()
	ctx := context.Background()
	ctx = logging.WithCorrelationID(ctx, correlationID)
	ctx = logging.WithOperation(ctx, "enumerate_brokers")

	// Initialize enterprise features if available
	if EnterpriseManager != nil {
		logger := EnterpriseManager.GetLogger()
		logger.Info(ctx, "Starting broker enumeration",
			logging.String("brokers", fmt.Sprintf("%v", Cfg.Brokers)),
			logging.Int("port", Cfg.Port),
		)

		// Record audit event
		auditRec := EnterpriseManager.GetAuditRecorder()
		if auditRec != nil {
			event := audit.NewEvent(audit.EventTypeAnalysisStarted).
				WithCorrelationID(correlationID).
				WithOperation("enumerate_brokers").
				WithResource("brokers", fmt.Sprintf("%v", Cfg.Brokers)).
				WithSuccess(true)
			audit.Record(ctx, event)
		}

		// Track metrics
		metrics.AnalysisCount().Inc()
		defer func() {
			duration := time.Since(startTime)
			metrics.AnalysisDuration().Observe(duration.Seconds())
		}()
	}

	if len(Cfg.Brokers) == 0 {
		fmt.Println()
		if err := utils.PrintStyledText("kcatcher"); err != nil {
			return fmt.Errorf("failed to print banner: %w", err)
		}
		if err := cmd.Help(); err != nil {
			return fmt.Errorf("failed to print help: %w", err)
		}
		return nil
	}

	// Validate brokers
	if err := utils.ValidateBrokers(Cfg.Brokers); err != nil {
		if EnterpriseManager != nil {
			EnterpriseManager.GetLogger().Error(ctx, "Broker validation failed",
				logging.Error(err))
		}
		return err
	}

	// Format broker addresses with port
	brokerAddrs := make([]string, len(Cfg.Brokers))
	for i, broker := range Cfg.Brokers {
		brokerAddrs[i] = fmt.Sprintf("%s:%d", broker, Cfg.Port)
	}

	// Create Kafka client
	client, err := kafka.NewClient(brokerAddrs, Cfg.Timeout)
	if err != nil {
		if EnterpriseManager != nil {
			EnterpriseManager.GetLogger().Error(ctx, "Failed to create Kafka client",
				logging.Error(err))
		}
		return fmt.Errorf("failed to connect to brokers: %w", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(ctx, Cfg.Timeout)
	defer cancel()

	// Collect all data
	data := &output.OutputData{}

	// Determine if we should show metadata
	showMetadata := Cfg.ShowMetadata || !Cfg.RunAnalysis

	// Always get metadata (needed internally even if not displayed)
	metadata, err := client.GetMetadata(ctx)
	if err != nil {
		if EnterpriseManager != nil {
			EnterpriseManager.GetLogger().Error(ctx, "Failed to retrieve metadata",
				logging.Error(err))
			metrics.ErrorsTotal().Inc()
		}
		return fmt.Errorf("failed to retrieve metadata: %w", err)
	}

	// Only include in output if showing metadata
	if showMetadata {
		data.Metadata = convertMetadata(metadata)
	}

	// Track raw data for analysis
	var clusterConfigs *kafka.ClusterConfigs
	var aclEntries []kafka.ACLEntry

	// Get configs if requested or needed for analysis
	if Cfg.EnumerateConfigs || Cfg.RunAnalysis {
		clusterConfigs, err = client.GetClusterConfigs(ctx)
		if err != nil {
			if EnterpriseManager != nil {
				EnterpriseManager.GetLogger().Error(ctx, "Failed to enumerate configs",
					logging.Error(err))
			}
			return fmt.Errorf("failed to enumerate configs: %w", err)
		}
		if Cfg.EnumerateConfigs {
			data.Configs = convertConfigs(clusterConfigs)
		}
	}

	// Get ACLs if requested or needed for analysis
	if Cfg.EnumerateACLs || Cfg.RunAnalysis {
		aclEntries, err = client.GetACLs(ctx)
		if err != nil {
			// ACL enumeration may fail if no authorizer is configured
			// For analysis, we continue without ACLs
			if !Cfg.RunAnalysis {
				if EnterpriseManager != nil {
					EnterpriseManager.GetLogger().Error(ctx, "Failed to enumerate ACLs",
						logging.Error(err))
				}
				return fmt.Errorf("failed to enumerate ACLs: %w", err)
			}
		}
		if Cfg.EnumerateACLs && err == nil {
			data.ACLs = convertACLs(aclEntries)
		}
	}

	// Sample messages if requested
	if Cfg.SampleTopic != "" {
		samples, err := client.SampleMessages(ctx, Cfg.SampleTopic, Cfg.SampleCount)
		if err != nil {
			if EnterpriseManager != nil {
				EnterpriseManager.GetLogger().Error(ctx, "Failed to sample messages",
					logging.Error(err))
			}
			return fmt.Errorf("failed to sample messages: %w", err)
		}
		data.Samples = convertSamples(samples)
	}

	var analysisResult *analyzer.AnalysisResult

	// Run security analysis if requested
	if Cfg.RunAnalysis {
		analysisCtx := &analyzer.AnalysisContext{
			Metadata: data.Metadata,
			Configs:  clusterConfigs,
			ACLs:     aclEntries,
		}

		engine := analyzer.DefaultEngine()
		analysisResult = engine.Analyze(analysisCtx)
		data.Analysis = convertAnalysisResult(analysisResult)

		// Track findings metrics
		if EnterpriseManager != nil {
			for _, finding := range analysisResult.Findings {
				metrics.FindingsCount(finding.Severity.String()).Inc()
			}
		}
	}

	// Generate compliance reports if analysis was performed
	if analysisResult != nil && EnterpriseManager != nil {
		complianceReports, err := compliance.GenerateComplianceReport(ctx, analysisResult, data.Metadata)
		if err == nil {
			// Store compliance reports in metadata
			if data.Analysis != nil {
				// Add compliance information to analysis output
				// This would be properly integrated in a full implementation
			}
		}
	}

	// Save report to storage if enterprise manager is available
	if EnterpriseManager != nil && EnterpriseManager.GetStore() != nil {
		report := &storage.Report{
			ID:            generateReportID(),
			Timestamp:     time.Now().UTC(),
			Brokers:       Cfg.Brokers,
			CorrelationID: correlationID,
			Data:          data,
			Metadata: map[string]interface{}{
				"duration_seconds": time.Since(startTime).Seconds(),
				"analysis_performed": Cfg.RunAnalysis,
			},
		}

		if err := EnterpriseManager.RecordAnalysis(ctx, report); err != nil {
			// Log error but don't fail the operation
			if EnterpriseManager.GetLogger() != nil {
				EnterpriseManager.GetLogger().Warn(ctx, "Failed to save report",
					logging.Error(err))
			}
		}
	}

	// Format and output
	formatter, err := output.NewFormatter(os.Stdout, Cfg.OutputFormat)
	if err != nil {
		return err
	}

	if err := formatter.Format(data); err != nil {
		return err
	}

	// Record successful completion
	if EnterpriseManager != nil {
		auditRec := EnterpriseManager.GetAuditRecorder()
		if auditRec != nil {
			event := audit.NewEvent(audit.EventTypeAnalysisCompleted).
				WithCorrelationID(correlationID).
				WithOperation("enumerate_brokers").
				WithSuccess(true).
				WithMetadata(map[string]interface{}{
					"duration_seconds": time.Since(startTime).Seconds(),
					"brokers_count": len(Cfg.Brokers),
				})
			audit.Record(ctx, event)
		}

		EnterpriseManager.GetLogger().Info(ctx, "Broker enumeration completed",
			logging.Duration(time.Since(startTime)),
		)
	}

	return nil
}

func generateCorrelationID() string {
	return fmt.Sprintf("kcatcher_%d_%x", time.Now().UnixNano(), time.Now().UnixNano()%1000000)
}

func generateReportID() string {
	return fmt.Sprintf("report_%d_%x", time.Now().UnixNano(), time.Now().UnixNano()%1000000)
}

