package metrics

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/1v4mp1r3/ebpf-rootkit-detector-lab/internal/events"
	"github.com/1v4mp1r3/ebpf-rootkit-detector-lab/internal/rules"
)

type Summary struct {
	EventsByType       map[string]int `json:"events_by_type"`
	FindingsBySeverity map[string]int `json:"findings_by_severity"`
	TotalEvents        int            `json:"total_events"`
	TotalFindings      int            `json:"total_findings"`
}

func BuildSummary(input []events.Event, findings []rules.Finding) Summary {
	summary := Summary{
		EventsByType:       make(map[string]int),
		FindingsBySeverity: make(map[string]int),
		TotalEvents:        len(input),
		TotalFindings:      len(findings),
	}
	for _, ev := range input {
		summary.EventsByType[string(ev.Type)]++
	}
	for _, f := range findings {
		summary.FindingsBySeverity[string(f.Severity)]++
	}
	return summary
}

func WritePrometheus(w io.Writer, summary Summary) error {
	lines := []string{
		"# HELP rootwatch_events_total Number of normalized kernel events.",
		"# TYPE rootwatch_events_total counter",
		fmt.Sprintf("rootwatch_events_total %d", summary.TotalEvents),
	}
	for _, key := range sortedKeys(summary.EventsByType) {
		lines = append(lines, fmt.Sprintf("rootwatch_events_by_type_total{type=%q} %d", key, summary.EventsByType[key]))
	}
	lines = append(lines,
		"# HELP rootwatch_findings_total Number of rule findings.",
		"# TYPE rootwatch_findings_total counter",
		fmt.Sprintf("rootwatch_findings_total %d", summary.TotalFindings),
	)
	for _, key := range sortedKeys(summary.FindingsBySeverity) {
		lines = append(lines, fmt.Sprintf("rootwatch_findings_by_severity_total{severity=%q} %d", key, summary.FindingsBySeverity[key]))
	}
	_, err := fmt.Fprintln(w, strings.Join(lines, "\n"))
	return err
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for key := range m {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	return keys
}
