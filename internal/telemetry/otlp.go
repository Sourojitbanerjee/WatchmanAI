// Copyright 2026 Sourojit Banerjee
// SPDX-License-Identifier: Apache-2.0

package telemetry

import (
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// ExporterOTLP identifies Watchman's native OpenTelemetry OTLP/HTTP JSON exporter.
const ExporterOTLP = "otlp"

// otlpAnyValue models an OTLP JSON AnyValue union.
type otlpAnyValue struct {
	StringValue *string `json:"stringValue,omitempty"`
	IntValue    *string `json:"intValue,omitempty"`
}

type otlpKeyValue struct {
	Key   string       `json:"key"`
	Value otlpAnyValue `json:"value"`
}

func otlpStringKV(k, v string) otlpKeyValue {
	val := v
	return otlpKeyValue{Key: k, Value: otlpAnyValue{StringValue: &val}}
}

func otlpIntKV(k string, v int64) otlpKeyValue {
	val := strconv.FormatInt(v, 10)
	return otlpKeyValue{Key: k, Value: otlpAnyValue{IntValue: &val}}
}

type otlpResource struct {
	Attributes []otlpKeyValue `json:"attributes"`
}

type otlpScope struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type otlpLogRecord struct {
	TimeUnixNano   string         `json:"timeUnixNano"`
	SeverityNumber int            `json:"severityNumber"`
	SeverityText   string         `json:"severityText"`
	Body           otlpAnyValue   `json:"body"`
	Attributes     []otlpKeyValue `json:"attributes,omitempty"`
}

type otlpScopeLogs struct {
	Scope      otlpScope       `json:"scope"`
	LogRecords []otlpLogRecord `json:"logRecords"`
}

type otlpResourceLogs struct {
	Resource  otlpResource    `json:"resource"`
	ScopeLogs []otlpScopeLogs `json:"scopeLogs"`
}

type otlpExportLogsRequest struct {
	ResourceLogs []otlpResourceLogs `json:"resourceLogs"`
}

func otlpSeverity(level string) (int, string) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case LevelDebug:
		return 5, "DEBUG"
	case LevelWarn:
		return 13, "WARN"
	case LevelError:
		return 17, "ERROR"
	default:
		return 9, "INFO"
	}
}

func otlpTimeUnixNano(ts string) string {
	if t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(ts)); err == nil {
		return strconv.FormatInt(t.UnixNano(), 10)
	}
	return strconv.FormatInt(time.Now().UTC().UnixNano(), 10)
}

// MarshalOTLPLogsPayload encodes a Watchman telemetry Event into an
// OpenTelemetry OTLP/HTTP JSON ExportLogsServiceRequest (/v1/logs).
func MarshalOTLPLogsPayload(serviceName string, ev Event) ([]byte, error) {
	safe := ev.Sanitize()
	svc := strings.TrimSpace(serviceName)
	if svc == "" {
		svc = "watchman"
	}
	sevNum, sevText := otlpSeverity(safe.Level)
	bodyText := safe.Message
	if bodyText == "" {
		bodyText = safe.Event
	}
	attrs := make([]otlpKeyValue, 0, 12+len(safe.Extra))
	addStr := func(k, v string) {
		if v != "" {
			attrs = append(attrs, otlpStringKV(k, v))
		}
	}
	addStr("watchman.category", safe.Category)
	addStr("watchman.event", safe.Event)
	addStr("watchman.transport", safe.Transport)
	addStr("watchman.verdict", safe.Verdict)
	addStr("watchman.layer", safe.Layer)
	addStr("watchman.reason_code", safe.ReasonCode)
	addStr("watchman.request_id", safe.RequestID)
	addStr("watchman.correlation_id", safe.CorrelationID)
	addStr("watchman.agent_ref", safe.AgentRef)
	addStr("watchman.session_ref", safe.SessionRef)
	addStr("watchman.target", safe.Target)
	if safe.FindingsCount > 0 {
		attrs = append(attrs, otlpIntKV("watchman.findings_count", int64(safe.FindingsCount)))
	}
	for k, v := range safe.Extra {
		if strings.TrimSpace(k) != "" {
			attrs = append(attrs, otlpStringKV("watchman.extra."+k, v))
		}
	}

	req := otlpExportLogsRequest{
		ResourceLogs: []otlpResourceLogs{
			{
				Resource: otlpResource{
					Attributes: []otlpKeyValue{
						otlpStringKV("service.name", svc),
						otlpStringKV("telemetry.sdk.name", "watchman-otlp"),
						otlpStringKV("telemetry.sdk.language", "go"),
					},
				},
				ScopeLogs: []otlpScopeLogs{
					{
						Scope: otlpScope{Name: "watchman.security", Version: "1"},
						LogRecords: []otlpLogRecord{
							{
								TimeUnixNano:   otlpTimeUnixNano(safe.Timestamp),
								SeverityNumber: sevNum,
								SeverityText:   sevText,
								Body:           otlpAnyValue{StringValue: &bodyText},
								Attributes:     attrs,
							},
						},
					},
				},
			},
		},
	}
	return json.Marshal(req)
}
