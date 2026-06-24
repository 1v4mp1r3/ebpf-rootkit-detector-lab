package main

import (
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/1v4mp1r3/ebpf-rootkit-detector-lab/internal/events"
	"github.com/1v4mp1r3/ebpf-rootkit-detector-lab/internal/metrics"
	"github.com/1v4mp1r3/ebpf-rootkit-detector-lab/internal/report"
	"github.com/1v4mp1r3/ebpf-rootkit-detector-lab/internal/rules"
	"github.com/1v4mp1r3/ebpf-rootkit-detector-lab/internal/version"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		printUsage()
		return nil
	}
	switch args[0] {
	case "replay":
		return runReplay(args[1:])
	case "metrics":
		return runMetrics(args[1:])
	case "version":
		fmt.Printf("rootwatch %s commit=%s date=%s\n", version.Version, version.Commit, version.Date)
		return nil
	case "help", "-h", "--help":
		printUsage()
		return nil
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func runReplay(args []string) error {
	fs := flag.NewFlagSet("replay", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	eventsPath := fs.String("events", "", "path to NDJSON event stream")
	rulesPath := fs.String("rules", "", "path to JSON rule config")
	jsonPath := fs.String("json", "", "write JSON report")
	htmlPath := fs.String("html", "", "write HTML report")
	textPath := fs.String("text", "", "write text report")
	failOn := fs.String("fail-on", "", "exit non-zero when severity is present: low, medium, high, critical")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *eventsPath == "" {
		return fmt.Errorf("--events is required")
	}
	input, cfg, findings, err := evaluate(*eventsPath, *rulesPath)
	if err != nil {
		return err
	}
	rep := report.New(*eventsPath, input, findings)

	if *jsonPath != "" {
		if err := writeFile(*jsonPath, func(f *os.File) error { return report.WriteJSON(f, rep) }); err != nil {
			return err
		}
	}
	if *htmlPath != "" {
		if err := writeFile(*htmlPath, func(f *os.File) error { return report.WriteHTML(f, rep) }); err != nil {
			return err
		}
	}
	if *textPath != "" {
		if err := writeFile(*textPath, func(f *os.File) error { return report.WriteText(f, rep) }); err != nil {
			return err
		}
	}
	if *jsonPath == "" && *htmlPath == "" && *textPath == "" {
		if err := report.WriteText(os.Stdout, rep); err != nil {
			return err
		}
	}

	_ = cfg
	if *failOn != "" && severityPresent(findings, rules.Severity(strings.ToLower(*failOn))) {
		return fmt.Errorf("findings include severity %s", strings.ToLower(*failOn))
	}
	return nil
}

func runMetrics(args []string) error {
	fs := flag.NewFlagSet("metrics", flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	eventsPath := fs.String("events", "", "path to NDJSON event stream")
	rulesPath := fs.String("rules", "", "path to JSON rule config")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *eventsPath == "" {
		return fmt.Errorf("--events is required")
	}
	input, _, findings, err := evaluate(*eventsPath, *rulesPath)
	if err != nil {
		return err
	}
	return metrics.WritePrometheus(os.Stdout, metrics.BuildSummary(input, findings))
}

func evaluate(eventsPath, rulesPath string) ([]events.Event, rules.Config, []rules.Finding, error) {
	input, err := events.LoadNDJSONFile(eventsPath)
	if err != nil {
		return nil, rules.Config{}, nil, err
	}
	cfg, err := rules.LoadConfig(rulesPath)
	if err != nil {
		return nil, rules.Config{}, nil, err
	}
	findings := rules.NewEngine(cfg).Evaluate(input)
	return input, cfg, findings, nil
}

func writeFile(path string, write func(*os.File) error) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return write(f)
}

func severityPresent(findings []rules.Finding, threshold rules.Severity) bool {
	for _, finding := range findings {
		if finding.Severity == threshold {
			return true
		}
	}
	return false
}

func printUsage() {
	fmt.Println(`Rootwatch - defensive eBPF rootkit detection lab

Usage:
  rootwatch replay  --events examples/events.ndjson [--rules examples/rules.json] [--json report.json] [--html report.html]
  rootwatch metrics --events examples/events.ndjson [--rules examples/rules.json]
  rootwatch version`)
}
