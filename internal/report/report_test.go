package report

import (
	"strings"
	"testing"
	"time"

	"github.com/1v4mp1r3/ebpf-rootkit-detector-lab/internal/events"
	"github.com/1v4mp1r3/ebpf-rootkit-detector-lab/internal/rules"
)

func TestReportWriters(t *testing.T) {
	input := []events.Event{
		{Timestamp: time.Date(2026, 6, 24, 9, 0, 0, 0, time.UTC), Type: events.EventExec, PID: 10, Comm: "bash", Path: "/bin/bash"},
	}
	findings := []rules.Finding{
		{Severity: rules.SeverityHigh, RuleID: "demo", Title: "Demo", Description: "Description", Recommendation: "Check", Event: input[0]},
	}
	rep := New("fixture", input, findings)

	var jsonOut strings.Builder
	if err := WriteJSON(&jsonOut, rep); err != nil {
		t.Fatalf("WriteJSON returned error: %v", err)
	}
	if !strings.Contains(jsonOut.String(), `"rule_id": "demo"`) {
		t.Fatalf("json report missing finding: %s", jsonOut.String())
	}

	var textOut strings.Builder
	if err := WriteText(&textOut, rep); err != nil {
		t.Fatalf("WriteText returned error: %v", err)
	}
	if !strings.Contains(textOut.String(), "Rootwatch report") {
		t.Fatalf("text report missing header: %s", textOut.String())
	}

	var htmlOut strings.Builder
	if err := WriteHTML(&htmlOut, rep); err != nil {
		t.Fatalf("WriteHTML returned error: %v", err)
	}
	if !strings.Contains(htmlOut.String(), "<title>Rootwatch Report</title>") {
		t.Fatalf("html report missing title: %s", htmlOut.String())
	}
}
