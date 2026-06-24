package metrics

import (
	"strings"
	"testing"
	"time"

	"github.com/1v4mp1r3/ebpf-rootkit-detector-lab/internal/events"
	"github.com/1v4mp1r3/ebpf-rootkit-detector-lab/internal/rules"
)

func TestWritePrometheus(t *testing.T) {
	input := []events.Event{
		{Timestamp: time.Now(), Type: events.EventExec, PID: 1, Path: "/bin/sh"},
	}
	findings := []rules.Finding{
		{Severity: rules.SeverityHigh, RuleID: "example"},
	}

	var b strings.Builder
	if err := WritePrometheus(&b, BuildSummary(input, findings)); err != nil {
		t.Fatalf("WritePrometheus returned error: %v", err)
	}
	out := b.String()
	for _, want := range []string{
		"rootwatch_events_total 1",
		"rootwatch_events_by_type_total{type=\"exec\"} 1",
		"rootwatch_findings_by_severity_total{severity=\"high\"} 1",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output missing %q:\n%s", want, out)
		}
	}
}
