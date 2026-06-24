package rules

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/1v4mp1r3/ebpf-rootkit-detector-lab/internal/events"
)

type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

type Finding struct {
	ID             string       `json:"id"`
	RuleID         string       `json:"rule_id"`
	Severity       Severity     `json:"severity"`
	Title          string       `json:"title"`
	Description    string       `json:"description"`
	Recommendation string       `json:"recommendation"`
	Tags           []string     `json:"tags"`
	Event          events.Event `json:"event"`
}

type Engine struct {
	cfg Config
}

func NewEngine(cfg Config) Engine {
	return Engine{cfg: cfg}
}

func (e Engine) Evaluate(input []events.Event) []Finding {
	var findings []Finding
	for i, ev := range input {
		findings = append(findings, e.evaluateEvent(i+1, ev)...)
	}
	sort.SliceStable(findings, func(i, j int) bool {
		return severityRank(findings[i].Severity) > severityRank(findings[j].Severity)
	})
	return findings
}

func (e Engine) evaluateEvent(index int, ev events.Event) []Finding {
	var findings []Finding

	if ev.Type == events.EventExec {
		if ev.ProcFSVisible != nil && !*ev.ProcFSVisible {
			findings = append(findings, finding(index, ev, "hidden-process", SeverityCritical,
				"Process is not visible through procfs",
				"The event stream reports an executed process that does not appear in procfs. This can indicate DKOM-style hiding, namespace abuse, or a broken sensor baseline.",
				"Collect a volatile snapshot, compare ps/procfs/eBPF views, and isolate the host if the mismatch is reproducible.",
				[]string{"rootkit", "procfs", "defense-evasion", "MITRE:T1014"}))
		}
		if hasPrefix(ev.Path, e.cfg.TempExecPrefixes) {
			findings = append(findings, finding(index, ev, "temp-exec", SeverityHigh,
				"Executable launched from a temporary filesystem",
				fmt.Sprintf("%s executed from %s, a location commonly used by droppers and living-off-temp payloads.", ev.Actor(), ev.Path),
				"Verify the file hash, parent process, user session, and whether the binary still exists on disk.",
				[]string{"execution", "tmpfs", "triage", "MITRE:T1059"}))
		}
		if isShell(ev.Path, e.cfg.ShellPaths) && containsName(ev.ParentComm, e.cfg.ServiceParents) {
			findings = append(findings, finding(index, ev, "service-shell", SeverityMedium,
				"Service process spawned an interactive shell",
				fmt.Sprintf("Parent %q spawned shell %q. This can be benign during maintenance, but is suspicious in unattended services.", ev.ParentComm, ev.Path),
				"Check web/server logs around the timestamp and validate whether this was an approved administrative action.",
				[]string{"web-shell", "service", "MITRE:T1059"}))
		}
		if !hasPrefix(ev.Path, e.cfg.AllowedExecPrefixes) && !hasPrefix(ev.Path, e.cfg.TempExecPrefixes) {
			findings = append(findings, finding(index, ev, "nonstandard-exec-path", SeverityLow,
				"Executable path is outside the baseline prefixes",
				fmt.Sprintf("Executable %s is outside the configured baseline prefixes.", ev.Path),
				"Review the binary owner, package provenance, and whether the path should be added to the local baseline.",
				[]string{"baseline", "inventory"}))
		}
	}

	if ev.Type == events.EventOpen && isWriteOpen(ev.Flags) {
		for _, sensitive := range e.cfg.SensitiveWritePaths {
			if ev.Path == sensitive || strings.HasPrefix(ev.Path, sensitive) {
				severity := SeverityHigh
				title := "Sensitive path opened with write flags"
				if ev.Path == "/etc/ld.so.preload" {
					severity = SeverityCritical
					title = "Dynamic linker preload file modified"
				}
				findings = append(findings, finding(index, ev, "sensitive-write", severity,
					title,
					fmt.Sprintf("%s opened %s with flags %q.", ev.Actor(), ev.Path, ev.Flags),
					"Confirm change authorization, collect file contents and metadata, and inspect the process lineage.",
					[]string{"persistence", "filesystem", "MITRE:T1574.006"}))
				break
			}
		}
	}

	if ev.Type == events.EventConnect && containsInt(ev.DstPort, e.cfg.SuspiciousPorts) {
		findings = append(findings, finding(index, ev, "suspicious-egress-port", SeverityHigh,
			"Outbound connection to suspicious port",
			fmt.Sprintf("%s connected to %s:%d, which matches the suspicious port baseline.", ev.Actor(), ev.DstIP, ev.DstPort),
			"Correlate with DNS, firewall logs, and process lineage. Block the destination if it is not approved.",
			[]string{"egress", "c2", "MITRE:T1105"}))
	}

	return findings
}

func finding(index int, ev events.Event, ruleID string, severity Severity, title, description, recommendation string, tags []string) Finding {
	ts := ev.Timestamp.UTC().Format("20060102T150405Z")
	return Finding{
		ID:             fmt.Sprintf("%s-%04d-%s", ts, index, ruleID),
		RuleID:         ruleID,
		Severity:       severity,
		Title:          title,
		Description:    description,
		Recommendation: recommendation,
		Tags:           tags,
		Event:          ev,
	}
}

func severityRank(sev Severity) int {
	switch sev {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

func hasPrefix(value string, prefixes []string) bool {
	for _, prefix := range prefixes {
		if strings.HasPrefix(value, prefix) {
			return true
		}
	}
	return false
}

func containsName(value string, names []string) bool {
	value = strings.ToLower(strings.TrimSpace(value))
	for _, name := range names {
		if value == strings.ToLower(name) {
			return true
		}
	}
	return false
}

func containsInt(value int, values []int) bool {
	for _, candidate := range values {
		if value == candidate {
			return true
		}
	}
	return false
}

func isWriteOpen(flags string) bool {
	flags = strings.ToUpper(flags)
	return strings.Contains(flags, "WRONLY") ||
		strings.Contains(flags, "RDWR") ||
		strings.Contains(flags, "WRITE") ||
		strings.Contains(flags, "CREAT") ||
		strings.Contains(flags, "TRUNC")
}

func isShell(p string, shells []string) bool {
	clean := path.Clean(p)
	for _, shell := range shells {
		if clean == path.Clean(shell) {
			return true
		}
	}
	return false
}

func SummarizeBySeverity(findings []Finding) map[Severity]int {
	out := map[Severity]int{
		SeverityCritical: 0,
		SeverityHigh:     0,
		SeverityMedium:   0,
		SeverityLow:      0,
	}
	for _, f := range findings {
		out[f.Severity]++
	}
	return out
}

func OldestNewest(input []events.Event) (time.Time, time.Time) {
	if len(input) == 0 {
		return time.Time{}, time.Time{}
	}
	oldest := input[0].Timestamp
	newest := input[0].Timestamp
	for _, ev := range input[1:] {
		if ev.Timestamp.Before(oldest) {
			oldest = ev.Timestamp
		}
		if ev.Timestamp.After(newest) {
			newest = ev.Timestamp
		}
	}
	return oldest, newest
}
