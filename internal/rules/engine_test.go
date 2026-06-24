package rules

import (
	"testing"
	"time"

	"github.com/1v4mp1r3/ebpf-rootkit-detector-lab/internal/events"
)

func TestEngineDetectsRootkitStyleSignals(t *testing.T) {
	hidden := false
	input := []events.Event{
		{
			Timestamp:     time.Date(2026, 6, 24, 9, 0, 0, 0, time.UTC),
			Type:          events.EventExec,
			PID:           100,
			UID:           0,
			Comm:          "kworker",
			Path:          "/tmp/.cache/.kworker",
			ProcFSVisible: &hidden,
		},
		{
			Timestamp: time.Date(2026, 6, 24, 9, 0, 1, 0, time.UTC),
			Type:      events.EventOpen,
			PID:       101,
			UID:       0,
			Comm:      "bash",
			Path:      "/etc/ld.so.preload",
			Flags:     "O_WRONLY|O_CREAT",
		},
		{
			Timestamp: time.Date(2026, 6, 24, 9, 0, 2, 0, time.UTC),
			Type:      events.EventConnect,
			PID:       102,
			UID:       33,
			Comm:      "bash",
			DstIP:     "203.0.113.10",
			DstPort:   4444,
		},
	}

	findings := NewEngine(DefaultConfig()).Evaluate(input)
	assertRule(t, findings, "hidden-process")
	assertRule(t, findings, "temp-exec")
	assertRule(t, findings, "sensitive-write")
	assertRule(t, findings, "suspicious-egress-port")
}

func TestEngineDetectsServiceShell(t *testing.T) {
	visible := true
	input := []events.Event{
		{
			Timestamp:     time.Date(2026, 6, 24, 9, 0, 0, 0, time.UTC),
			Type:          events.EventExec,
			PID:           200,
			UID:           33,
			Comm:          "bash",
			ParentComm:    "nginx",
			Path:          "/bin/bash",
			ProcFSVisible: &visible,
		},
	}

	findings := NewEngine(DefaultConfig()).Evaluate(input)
	assertRule(t, findings, "service-shell")
}

func assertRule(t *testing.T, findings []Finding, ruleID string) {
	t.Helper()
	for _, finding := range findings {
		if finding.RuleID == ruleID {
			return
		}
	}
	t.Fatalf("rule %q not found in %#v", ruleID, findings)
}
